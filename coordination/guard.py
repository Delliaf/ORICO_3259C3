"""Reject tracked private/generated binaries. Path check, not a secret scanner."""
import subprocess
from pathlib import PurePosixPath
FORBIDDEN={".bin",".rom",".img",".hex",".zip",".7z",".rar",".evtx",".pcap",".pcapng",".key",".pem",".exe",".dll",".log"}
def prohibited(name):
    p=PurePosixPath(name)
    return ("local" in p.parts or "local_only" in p.parts or p.suffix.lower() in FORBIDDEN or
            p.name==".env" or p.name.startswith(".env."))
def main():
    names=subprocess.check_output(["git","ls-files","-z"]).decode().split("\0")
    bad=[n for n in names if n and prohibited(n)]
    if bad:
        raise SystemExit("Forbidden tracked paths: "+", ".join(bad))
    print("PASS: tracked path hygiene (not a content/secret scan)")
if __name__=="__main__":
    main()
