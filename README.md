# VaultGoblin

A password-protected folder you can carry on a USB drive and open on **macOS, Windows, or Linux** — no installer, no admin rights, no cloud account. Unlock it, work with your files like a normal folder, and lock it back up when you're done.

## Download

Grab [`VaultGoblin.zip`](VaultGoblin.zip) from this repo, unzip it, and copy the `VaultGoblin` folder onto a USB drive (formatted exFAT). It has the program for each OS plus a short readme. Or build it yourself — see [Build](#build) below.

## Why I built it

I was getting ready to travel and wanted to keep copies of my important documents — passport scan, insurance card, booking confirmations, a backup of some IDs — on a little USB drive in my bag. The problem was obvious: if I lost the drive, or someone picked it up, or I had to borrow a hotel or library computer, all of that was just sitting there in the open.

The existing options didn't quite fit. macOS encrypted disk images only open on a Mac. BitLocker is a Windows thing. Password-protected zip files mean unpacking and repacking every time I want to glance at one file. I wanted something dead simple: plug in the drive, type a password, and the folder opens — on whatever computer I happen to be in front of.

So I wrote VaultGoblin. It's one small program (built for each OS) that lives on the drive next to an encrypted vault. Everything stays encrypted at rest; it's only decrypted, in a temporary folder, while I actually have it open, and it's wiped when I lock it.

## What it does

- **Runs straight from the drive.** Nothing is installed on the computer. The only thing written to that machine is the decrypted copy while the vault is open, and that gets wiped on lock.
- **Same vault on three systems.** Build for macOS (Intel + Apple Silicon), Windows, and Linux. One vault, any of them.
- **Edit in place.** Once unlocked it's just a folder. Add, open, edit, delete — no unpack/repack dance. Changes save every 30 seconds.
- **Fast even when it's big.** Each file is encrypted on its own, so a save only rewrites what actually changed. Adding a file to a multi-gigabyte vault takes about as long as copying that one file.
- **Clean lock-up.** Locking saves, then securely wipes the decrypted copy off the computer.

## How it works

The vault is a folder (`Private.vault`) containing:

- `vault.manifest` — an encrypted index of every file: path, size, timestamp, and which blob holds its contents.
- `blobs/` — one encrypted blob per file.

**Unlocking** reads the manifest, derives the key from your password, and decrypts each blob into a private temporary folder (in RAM on Linux), which is what opens in your file manager.

**Saving** walks that folder, compares it to the manifest, and only re-encrypts files that are new or changed. New blobs are written first, then the manifest is swapped in atomically, then anything no longer referenced is deleted — so a drive pulled mid-save never leaves the vault in a broken state.

**Locking** does a final save and overwrites-then-removes the decrypted copy.

### Crypto

- **AES-256-GCM** for every file and for the manifest. GCM authenticates as well as encrypts, so tampering or corruption is caught instead of silently decrypting to garbage.
- **scrypt** (N=2¹⁷, r=8, p=1) turns the password into the key. scrypt deliberately needs a lot of memory per guess (~128 MB here), which is what makes large-scale password cracking expensive.
- Fresh random **nonce** on every encryption; never reused.
- Large files are encrypted in 4 MB chunks, and each chunk is bound to its position in the file via the authentication tag, so chunks can't be reordered, swapped between files, or truncated without detection.

## Honest limits

I built this for myself and I think it's solid, but I want to be straight about what it is:

- The cryptographic building blocks (AES-256-GCM, scrypt) are standard and well-trusted, but **the way I've assembled them hasn't been independently audited.** Treat it as a personal tool, not a replacement for something like [VeraCrypt](https://www.veracrypt.fr) or [Cryptomator](https://cryptomator.org) if your threat model is serious.
- **There's no password recovery.** Forget the password and the data is gone. Keep a backup of the `Private.vault` folder somewhere safe — it stays encrypted, so a copy is safe to store anywhere.
- While the vault is open, the decrypted files live in a temp folder on that computer. Don't unlock it on a machine you don't trust.
- Managed computers (some school/work PCs) that block running programs from USB drives will block this too. That's their rule, by design.
- Desktop only — no iOS/Android. Phones don't allow this kind of standalone program.

## Build

With [Go](https://go.dev) installed:

```sh
./build.sh      # writes binaries for all three systems into dist/
```

Or for just your own machine:

```sh
go build -o VaultGoblin .
```

## Use

1. Put the program for your OS and the `Private.vault` folder together on a USB drive (formatted exFAT so all three systems can read it).
2. Double-click the program.
3. Type your password (12+ characters — a short sentence works well). The first run creates the vault.
4. Your folder opens. Do your thing.
5. Press Enter in the program window (or just close it) to save and lock.

## License

MIT — see [LICENSE](LICENSE).
