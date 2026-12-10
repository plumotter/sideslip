# sideslip


> [!CAUTION]
> This repository, sideslip, and all associated code, techniques, and
> information are provided strictly for educational and academic research
> purposes.
>
> The loader and its techniques have been validated against commercial
> antivirus engines and are meant to be used by defensive engineers to
> research attack patterns, develop detection capabilities, and enhance
> security products.
>
> You are required to use this knowledge and these tools only on systems you
> own or have explicit, written permission to test. Any unauthorized use
> against systems you do not own is illegal and strictly prohibited.
>
> This tool was created to advance the field of defensive cybersecurity. The
> author assumes no liability and is not responsible for any misuse or damage
> caused by this software.
>
> By accessing this repository, you acknowledge that you understand its
> purpose is to learn about modern loader techniques and evasion tactics, and
> ultimately to improve our collective ability to defend against them.

## About

sideslip is a shellcode loader that demonstrates a DLL sideproxying attack (a combination of DLL sideloading and DLL proxying) by shipping as a Windows x64 proxy DLL where you give it a raw payload file and it gives you back a DLL that forwards its exports to a real library, carries the payload as encrypted ciphertext outside every PE section, and executes it from pages that are image backed of a signed system module

this is only the loader, not a c2! the artifact (libnettle-8.dll by default) expects to sit next to a host executable importing that name with the genuine library renamed beside it (libnettle_8.dll). setting this pair up is not included in this build, it is your job.

## Features

- runs from DllMain which means it resolves ntdll by hashed name, spawns a worker thread, returns true, and the host keeps running

- the import table is two DLLs and 24 plain functions (KERNEL32, msvcrt) and every sensitive API which includes the fiber trio and the child spawn trio is resolved at runtime by hash lookup against ntdll/kernelbase/kernel32 exports, so nothing interesting appears in the IAT and nothing binds through a hooked import

- the payload is encrypted when at rest with a ChaCha20 key and nonce freshly generated per build, deflated first, validated per round trip in the builder and it is carried in the file's PE overlay, after the last section, located at runtime from a trailer 16 bytes long. on disk the DLL is the size of a small library and the ciphertext is outside every section hash. at load the capsule is verified by SHA-256 against a value hardcoded into the binary before execution

- module stomping included, which means the payload is copied into a view of a signed system DLL mapped backed by an image (builtin candidate list, e.g. wintypes.dll) and run from there, so from executable pages whose backing file is a Microsoft signed module. falls back to direct RX exec of a private allocation if nothing works (in this case i recommend patching so it never runs, since this is terrible for you), and no rwx is implemented

- indirect syscalls included means that every syscall stub traps through a syscall;ret gadget located inside ntdll canonical export sites, so the instruction that enters the kernel is signed module code and not loader .text, hooked stubs are in this one tolerated, and a clean ntdll image read straight off disk restores the loaders own stubs at runtime

- spoofing return address exec path syscalls are entered through a trampoline that pre pushes a chain of ret sites taken from ntdll/kernelbase/kernel32, hence a stack walk above a syscall sees signed module code at every hop instead of an anonymous alloc

- the loader also tries some userland telemetry binding by clasically ret patching the host ETW event write and AMSI scan entry points and forces a consistent AMSI state before the payload does anything, but this is really just well known and nothing special


- lots of sleeping


## Demo

![demo](demo/demo.gif)

full quality: [dem.mp4](demo/dem.mp4)


## Build



from Linux/WSL (`cmake`, `mingw-w64`, `python3` + `pefile`):

```sh
./build.sh /path/to/payload.bin build/out.dll
```

```sh
build.bat payload.bin out.dll        # python + cmake + gcc on path pls
python3 build.py payload.bin out.dll
make artifact ppp=payload.bin
```

```sh
docker build -t sideslip .
docker run --rm -v "$PWD:/w" -v "$ppp:/p/payload.bin:ro" sideslip \
    bash /src/build.sh /p/payload.bin /w/out.dll
```

to execute, rename `out.dll` to `libnettle-8.dll`, put the real library beside it as `libnettle_8.dll`, put both beside a host that imports that name,
start the host


- Validated on Windows 11 x64, win 10 should be supported since no functionality should afaik break, but exercise caution when testing on different versions
- ret address spoofing assumes no forced CET
- ETW/AMSI patching is itself a tale to tell, srry
- also, just to clarify for those who might not have picked up the point, this ia ldr is not novel, nor does it implement any novel techniques in the world of userland mw. sideproxying is quite a fun technique but it is well known, and so is practically everything here, including module stomping, indirect syscalls... we have had these for such a long time now. and even so, you can still see how incompetent some engines still are. the fun thought behind this one is the dll and exe of choice for sideproxying/export forwarding, fzsftp.exe (sftp module for filezilla, which is built on puttys psftp component) is an interesting target.



## Licence

MIT. See [LICENSE](LICENSE).
