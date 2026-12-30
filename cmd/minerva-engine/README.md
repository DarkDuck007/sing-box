# minerva-engine

The program that Minerva starts to decide where each connection goes. It is based on sing-box, and changed: this repository is a fork, and
this folder is a small `main` around it with only the parts that Minerva uses, plus

- `stats.go`: with `-stats`, one line of JSON a second about the traffic of each connection
- `hostudp_linux.go`: UDP from a TUN device that another process made
- `../../protocol/minervajail`: an inbound for apps in network namespaces of their own (Linux), or behind an adapter (Windows)

It isn't made or endorsed by the authors of sing-box.

## Build

```sh
./build.sh          # Linux and Windows, into dist/
OUT=/some/folder SKIP_TESTS=1 ./build.sh
```

This is a Go module of its own, so that merges from sing-box don't touch the versions it is built from. Minerva's packages are built with this script; `SOURCES.txt` in a package names
the commit, the version and Go's version. With those the same files come out:

```sh
git checkout <commit> && ENGINE_VERSION=<version> SKIP_TESTS=1 ./build.sh
```

## Licence

GPL, version 3 or later: see `LICENSE`. sing-box's own notice, with its addition about the name, is in `../../LICENSE`.
