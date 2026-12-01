// VaultGoblin keeps a password-protected folder on a USB drive that opens on
// macOS, Windows and Linux without installing anything. Unlock it, work with
// your files as an ordinary folder, and lock it when you walk away.
//
// On disk the vault is a directory: one encrypted blob per file plus an
// encrypted manifest holding the names, sizes and timestamps. Unlocking
// decrypts everything into a private temp folder; a save re-encrypts only the
// files you actually touched, so it stays quick whether the vault holds a few
// documents or many gigabytes.
//
// Crypto is AES-256-GCM with a key derived by scrypt (N=2^17, r=8 — roughly
// 128 MB of memory per password guess, which is what makes brute-forcing
// painful). Every blob and the manifest gets a fresh random nonce and is
// authenticated, so corruption or tampering shows up as an error instead of
// garbage. Vaults written by the older single-file format are read and
// upgraded on first open.
package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/bits"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	vaultDir     = "Private.vault"
	manifestFile = "vault.manifest"
	blobsSub     = "blobs"
	scryptN      = 1 << 17
	chunkSize    = 1 << 22 // 4 MB: bounds memory per file so huge files don't load whole into RAM
)

var in = bufio.NewReader(os.Stdin)

type entry struct {
	Path string `json:"p"`
	Blob string `json:"b,omitempty"` // "" for a directory
	Size int64  `json:"s,omitempty"`
	Mod  int64  `json:"m,omitempty"`
	Dir  bool   `json:"d,omitempty"`
}

func main() {
	fmt.Println("VaultGoblin")
	if err := run(); err != nil {
		fmt.Println("\nError:", err)
	}
	ask("\nPress Enter to close.")
}

func run() error {
	exe, _ := os.Executable()
	exe, _ = filepath.EvalSymlinks(exe)
	vpath := filepath.Join(filepath.Dir(exe), vaultDir)

	var g cipher.AEAD
	var salt, migrated []byte
	commit := map[string]entry{}
	force := false

	switch info, statErr := os.Stat(vpath); {
	case errors.Is(statErr, fs.ErrNotExist): // brand-new vault
		pw := password("Choose a password: ")
		if len([]rune(pw)) < 12 || pw != password("Type it again: ") {
			return errors.New("passwords must match and be at least 12 characters (a short sentence works well)")
		}
		salt = random(16)
		g = gcmFor(scrypt(pw, salt, scryptN, 8, 32))
		force = true

	case statErr != nil:
		return statErr

	case !info.IsDir(): // old single-file vault -> decrypt, then migrate to the folder format
		data, err := os.ReadFile(vpath)
		if err != nil {
			return err
		}
		if len(data) < 48 || string(data[:3]) != "SFV" {
			return errors.New("Private.vault is damaged")
		}
		for try := 1; ; try++ {
			pw := password("Password: ")
			if pt, err := newGCM(data[3], pw, data[4:20]).Open(nil, data[20:32], data[32:], data[:20]); err == nil {
				migrated = pt
				salt = random(16)
				g = gcmFor(scrypt(pw, salt, scryptN, 8, 32))
				break
			} else if try == 3 {
				return errors.New("wrong password")
			}
			fmt.Println("Wrong password, try again.")
		}
		os.Rename(vpath, vpath+".old") // keep the old vault as a backup
		force = true

	default: // existing folder vault (v3)
		md, err := os.ReadFile(filepath.Join(vpath, manifestFile))
		if err != nil {
			return errors.New("vault manifest is missing or unreadable")
		}
		if len(md) < 48 || string(md[:4]) != "SFV3" {
			return errors.New("Private.vault is damaged")
		}
		salt = md[4:20]
		for try := 1; ; try++ {
			key := scrypt(password("Password: "), salt, scryptN, 8, 32)
			if js, err := gcmFor(key).Open(nil, md[20:32], md[32:], md[:20]); err == nil {
				var ents []entry
				if err := json.Unmarshal(js, &ents); err != nil {
					return err
				}
				for _, e := range ents {
					commit[e.Path] = e
				}
				g = gcmFor(key)
				break
			} else if try == 3 {
				return errors.New("wrong password")
			}
			fmt.Println("Wrong password, try again.")
		}
		cleanOrphans(vpath, commit) // reclaim space from files deleted in older versions
	}

	tmp, err := tempDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(tmp, "Private")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		wipe(tmp)
		return err
	}
	if migrated != nil {
		err = unzip(migrated, dir)
	} else {
		err = extractAll(vpath, g, commit, dir)
	}
	if err != nil {
		wipe(tmp)
		return err
	}

	var mu sync.Mutex
	locked := false
	save := func(final bool) error {
		mu.Lock()
		defer mu.Unlock()
		if locked {
			return nil
		}
		cur := scan(dir)
		var changed []entry
		removed := false
		for p, e := range cur {
			if e.Dir {
				continue
			}
			if old, ok := commit[p]; ok && old.Blob != "" && old.Size == e.Size && old.Mod == e.Mod {
				e.Blob = old.Blob // unchanged: reuse its existing blob
				cur[p] = e
			} else {
				e.Blob = hex.EncodeToString(random(16))
				cur[p] = e
				changed = append(changed, e)
			}
		}
		for p := range commit {
			if _, ok := cur[p]; !ok {
				removed = true
			}
		}
		if len(changed) > 0 || removed || force {
			if err := persist(vpath, g, salt, dir, cur, changed); err != nil {
				fmt.Println("\nCOULD NOT SAVE:", err, "\nUnlocked files are still at:", dir)
				return err
			}
			commit, force = cur, false
		}
		if final {
			locked = true
			wipe(tmp)
			fmt.Println("\nSaved and locked. The unlocked copy was wiped.")
		}
		return nil
	}

	sig := make(chan os.Signal, 1) // closing the window or Ctrl+C also saves and locks
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	go func() { <-sig; save(true); os.Exit(0) }()
	go func() {
		for range time.Tick(30 * time.Second) {
			save(false)
		}
	}()

	if force { // write the vault now so a brand-new or migrated vault exists immediately
		if err := save(false); err != nil {
			return err
		}
	}
	openMgr(dir)
	fmt.Println("\nUnlocked:", dir, "\nChanges save to the drive every 30 seconds (only what you changed).")
	ask("\nWhen done, save and close your files, then press Enter to lock.")
	return save(true)
}

// Snapshot of the unlocked working folder: what files exist and their sizes/times.

func scan(dir string) map[string]entry {
	cur := map[string]entry{}
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return err
		}
		if skipJunk(d.Name()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			cur[rel] = entry{Path: rel, Dir: true}
		} else if info, e := d.Info(); e == nil && info.Mode().IsRegular() {
			cur[rel] = entry{Path: rel, Size: info.Size(), Mod: info.ModTime().UnixNano()}
		}
		return nil
	})
	return cur
}

func skipJunk(n string) bool {
	switch n {
	case ".DS_Store", "Thumbs.db", "desktop.ini", ".Spotlight-V100", ".Trashes", ".fseventsd":
		return true
	}
	return strings.HasPrefix(n, "._") || strings.HasPrefix(n, "~$")
}

// Saving writes the changed files as new blobs, rewrites the manifest, and
// drops blobs nothing references anymore.

func persist(vpath string, g cipher.AEAD, salt []byte, dir string, cur map[string]entry, changed []entry) error {
	if err := os.MkdirAll(filepath.Join(vpath, blobsSub), 0o700); err != nil {
		return err
	}
	// Encrypt changed files in parallel to .tmp blobs, then swap them in.
	if err := parallel(changed, func(e entry) error {
		b := filepath.Join(vpath, blobsSub, e.Blob)
		if err := encryptFile(filepath.Join(dir, filepath.FromSlash(e.Path)), b+".tmp", g, e.Blob); err != nil {
			return err
		}
		return os.Rename(b+".tmp", b)
	}); err != nil {
		return err
	}
	ents := make([]entry, 0, len(cur))
	for _, e := range cur {
		ents = append(ents, e)
	}
	if err := writeManifest(vpath, g, salt, ents); err != nil {
		return err
	}
	cleanOrphans(vpath, cur) // free the space of deleted and replaced files right away
	return nil
}

// cleanOrphans deletes every blob (and stray .tmp) not referenced by the given manifest.
func cleanOrphans(vpath string, m map[string]entry) {
	keep := map[string]bool{}
	for _, e := range m {
		if e.Blob != "" {
			keep[e.Blob] = true
		}
	}
	des, err := os.ReadDir(filepath.Join(vpath, blobsSub))
	if err != nil {
		return
	}
	for _, de := range des {
		if n := de.Name(); strings.HasSuffix(n, ".tmp") || !keep[n] {
			os.Remove(filepath.Join(vpath, blobsSub, n))
		}
	}
}

func writeManifest(vpath string, g cipher.AEAD, salt []byte, ents []entry) error {
	js, err := json.Marshal(ents)
	if err != nil {
		return err
	}
	hdr := append([]byte("SFV3"), salt...)
	nonce := random(12)
	out := g.Seal(append(append([]byte{}, hdr...), nonce...), nonce, js, hdr)
	mp := filepath.Join(vpath, manifestFile)
	f, err := os.Create(mp + ".tmp")
	if err != nil {
		return err
	}
	if _, err = f.Write(out); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(mp + ".tmp")
		return err
	}
	if _, e := os.Stat(mp); e == nil {
		os.Remove(mp + ".bak")
		os.Rename(mp, mp+".bak")
	}
	return os.Rename(mp+".tmp", mp)
}

// Unlocking: decrypt every file back into the working folder.

func extractAll(vpath string, g cipher.AEAD, commit map[string]entry, dir string) error {
	var files []entry
	for _, e := range commit {
		p := filepath.Join(dir, filepath.FromSlash(e.Path))
		if !within(dir, p) {
			continue
		}
		if e.Dir {
			os.MkdirAll(p, 0o700)
		} else {
			files = append(files, e)
		}
	}
	return parallel(files, func(e entry) error {
		p := filepath.Join(dir, filepath.FromSlash(e.Path))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		if err := decryptBlob(filepath.Join(vpath, blobsSub, e.Blob), p, g, e.Blob); err != nil {
			return err
		}
		os.Chtimes(p, time.Unix(0, e.Mod), time.Unix(0, e.Mod))
		return nil
	})
}

// Files are encrypted in 4 MB chunks so even a huge file never has to sit in
// memory all at once. Each chunk is bound to its position in the file.

// aad binds each chunk to its file, position and end, so chunks can't be swapped, reordered or truncated.
func aad(blob string, idx uint32, last bool) []byte {
	b := append([]byte(blob), 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(b[len(blob):], idx)
	if last {
		b[len(b)-1] = 1
	}
	return b
}

func encryptFile(src, dst string, g cipher.AEAD, blob string) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	defer f.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	r := bufio.NewReaderSize(f, chunkSize)
	w := bufio.NewWriter(out)
	buf := make([]byte, chunkSize)
	for idx := uint32(0); ; idx++ {
		n, rerr := io.ReadFull(r, buf)
		if rerr != nil && rerr != io.EOF && rerr != io.ErrUnexpectedEOF {
			out.Close()
			return rerr
		}
		_, perr := r.Peek(1)
		last := perr != nil
		nonce := random(12)
		ct := g.Seal(nil, nonce, buf[:n], aad(blob, idx, last))
		var h [4]byte
		v := uint32(len(ct))
		if last {
			v |= 1 << 31
		}
		binary.BigEndian.PutUint32(h[:], v)
		if _, err = w.Write(h[:]); err == nil {
			_, err = w.Write(nonce)
		}
		if err == nil {
			_, err = w.Write(ct)
		}
		if err != nil {
			out.Close()
			return err
		}
		if last {
			break
		}
	}
	if err = w.Flush(); err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

func decryptBlob(src, dst string, g cipher.AEAD, blob string) error {
	f, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("missing data for a file (vault incomplete)")
	}
	defer f.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	r := bufio.NewReaderSize(f, chunkSize)
	w := bufio.NewWriter(out)
	for idx := uint32(0); ; idx++ {
		var h [4]byte
		if _, err = io.ReadFull(r, h[:]); err == io.EOF {
			break
		} else if err != nil {
			out.Close()
			return err
		}
		v := binary.BigEndian.Uint32(h[:])
		last := v>>31 == 1
		nonce := make([]byte, 12)
		ct := make([]byte, v&0x7fffffff)
		if _, err = io.ReadFull(r, nonce); err == nil {
			_, err = io.ReadFull(r, ct)
		}
		if err != nil {
			out.Close()
			return err
		}
		pt, err := g.Open(nil, nonce, ct, aad(blob, idx, last))
		if err != nil {
			out.Close()
			return errors.New("a file is damaged or was tampered with")
		}
		if _, err = w.Write(pt); err != nil {
			out.Close()
			return err
		}
		if last {
			break
		}
	}
	if err = w.Flush(); err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return err
}

// Turning a password into a key.

func gcmFor(key []byte) cipher.AEAD {
	b, _ := aes.NewCipher(key)
	g, _ := cipher.NewGCM(b)
	return g
}

// newGCM opens old single-file vaults: version '1' used PBKDF2, '2' used scrypt.
func newGCM(version byte, pw string, salt []byte) cipher.AEAD {
	if version == '1' {
		k, _ := pbkdf2.Key(sha256.New, pw, salt, 600_000, 32)
		return gcmFor(k)
	}
	return gcmFor(scrypt(pw, salt, scryptN, 8, 32))
}

// scrypt (RFC 7914, p=1), written out because only Go's standard library is available.
func scrypt(pw string, salt []byte, N, r, keyLen int) []byte {
	b, _ := pbkdf2.Key(sha256.New, pw, salt, 1, 128*r)
	x, y, v := make([]uint32, 32*r), make([]uint32, 32*r), make([]uint32, 32*r*N)
	for i := range x {
		x[i] = binary.LittleEndian.Uint32(b[4*i:])
	}
	for i := 0; i < N; i++ {
		copy(v[i*32*r:], x)
		blockMix(x, y, r)
	}
	for i := 0; i < N; i++ {
		j := int(x[(2*r-1)*16]) & (N - 1)
		for k := range x {
			x[k] ^= v[j*32*r+k]
		}
		blockMix(x, y, r)
	}
	for i, w := range x {
		binary.LittleEndian.PutUint32(b[4*i:], w)
	}
	key, _ := pbkdf2.Key(sha256.New, pw, b, 1, keyLen)
	return key
}

func blockMix(b, y []uint32, r int) {
	var x [16]uint32
	copy(x[:], b[(2*r-1)*16:])
	for i := 0; i < 2*r; i++ {
		for j := range x {
			x[j] ^= b[i*16+j]
		}
		salsa8(&x)
		copy(y[(i%2*r+i/2)*16:], x[:])
	}
	copy(b, y)
}

func salsa8(b *[16]uint32) {
	x := *b
	for i := 0; i < 4; i++ {
		q := func(a, bb, c, d int) {
			x[bb] ^= bits.RotateLeft32(x[a]+x[d], 7)
			x[c] ^= bits.RotateLeft32(x[bb]+x[a], 9)
			x[d] ^= bits.RotateLeft32(x[c]+x[bb], 13)
			x[a] ^= bits.RotateLeft32(x[d]+x[c], 18)
		}
		q(0, 4, 8, 12)
		q(5, 9, 13, 1)
		q(10, 14, 2, 6)
		q(15, 3, 7, 11)
		q(0, 1, 2, 3)
		q(5, 6, 7, 4)
		q(10, 11, 8, 9)
		q(15, 12, 13, 14)
	}
	for i := range b {
		b[i] += x[i]
	}
}

// Reading the old single-file vault format during an upgrade.

func unzip(data []byte, dir string) error {
	if len(data) == 0 {
		return nil
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		p := filepath.Join(dir, filepath.FromSlash(f.Name))
		if !within(dir, p) {
			continue
		}
		if f.FileInfo().IsDir() {
			os.MkdirAll(p, 0o700)
			continue
		}
		os.MkdirAll(filepath.Dir(p), 0o700)
		rc, err := f.Open()
		if err != nil {
			return err
		}
		w, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err == nil {
			_, err = io.Copy(w, rc)
			w.Close()
		}
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// Small helpers.

func parallel[T any](items []T, fn func(T) error) error {
	n := min(runtime.NumCPU(), 6, len(items))
	if n <= 1 {
		for _, it := range items {
			if err := fn(it); err != nil {
				return err
			}
		}
		return nil
	}
	sem := make(chan struct{}, n)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first error
	for _, it := range items {
		mu.Lock()
		stop := first != nil
		mu.Unlock()
		if stop {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(it T) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := fn(it); err != nil {
				mu.Lock()
				if first == nil {
					first = err
				}
				mu.Unlock()
			}
		}(it)
	}
	wg.Wait()
	return first
}

func within(dir, p string) bool {
	return strings.HasPrefix(p, filepath.Clean(dir)+string(os.PathSeparator))
}

func tempDir() (string, error) {
	base := os.TempDir()
	if runtime.GOOS == "linux" {
		if _, err := os.Stat("/dev/shm"); err == nil {
			base = "/dev/shm"
		}
	}
	return os.MkdirTemp(base, "vault-")
}

func wipe(root string) {
	zeros := make([]byte, 1<<16)
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if f, e := os.OpenFile(p, os.O_WRONLY, 0); e == nil {
				info, _ := f.Stat()
				for n := info.Size(); n > 0; n -= int64(len(zeros)) {
					f.Write(zeros[:min(n, int64(len(zeros)))])
				}
				f.Sync()
				f.Close()
			}
		}
		return nil
	})
	os.RemoveAll(root)
}

func openMgr(dir string) {
	cmd := map[string]string{"darwin": "open", "windows": "explorer"}[runtime.GOOS]
	if cmd == "" {
		cmd = "xdg-open"
	}
	if c := exec.Command(cmd, dir); c.Start() == nil {
		go c.Wait()
	}
}

func random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}

func ask(msg string) string {
	fmt.Println(msg)
	s, _ := in.ReadString('\n')
	return strings.TrimRight(s, "\r\n")
}

func password(prompt string) string {
	fmt.Print(prompt)
	defer hideInput()()
	s, _ := in.ReadString('\n')
	fmt.Println()
	return strings.TrimRight(s, "\r\n")
}
