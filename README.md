# evault

## Building `evault-verify.exe`

Build it from inside `verifier/`:

```powershell
cd verifier
cargo build --release
```

The program is then `verifier/target/release/evault-verify.exe`.

Cargo reads `verifier/.cargo/config.toml`, which links the C runtime into the program, only when it is
started inside `verifier/`. Built from anywhere else, even with `--manifest-path`, the program also needs
`VCRUNTIME140.dll` and does not start on a PC without the Visual C++ Redistributable.
