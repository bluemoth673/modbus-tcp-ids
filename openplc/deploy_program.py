#!/usr/bin/env python3
"""
deploy_program.py - upload tank.st to OpenPLC, compile it and start the PLC.

Does the same clicks you would do in the web UI (http://localhost:8080,
login openplc/openplc): Programs -> Upload -> Compile -> Start PLC.
"""
import argparse
import os
import re
import sys
import time

import requests


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://localhost:8080")
    ap.add_argument("--user", default="openplc")
    ap.add_argument("--password", default="openplc")
    ap.add_argument("--file", default=os.path.join(here, "tank.st"))
    a = ap.parse_args()
    s = requests.Session()

    for _ in range(30):                                    # wait for the web UI
        try:
            s.get(a.url + "/login", timeout=2)
            break
        except requests.ConnectionError:
            time.sleep(2)
    r = s.post(a.url + "/login", data={"username": a.user, "password": a.password})
    if "login" in r.url:
        sys.exit("login failed")
    print("[+] logged in")
    s.get(a.url + "/stop_plc")

    with open(a.file, "rb") as f:
        r = s.post(a.url + "/upload-program", files={"file": ("tank.st", f)})
    m = re.search(r"name=['\"]prog_file['\"][^>]*value=['\"]([^'\"]+)['\"]", r.text) or \
        re.search(r"value=['\"](\d+\.st)['\"]", r.text)
    if not m:
        sys.exit("upload failed - could not find stored file name")
    stored = m.group(1)
    print(f"[+] uploaded as {stored}")
    s.post(a.url + "/upload-program-action", data={
        "prog_name": "Water tank", "prog_descr": "Modbus IDS lab", "prog_file": stored,
        "epoch_time": str(int(time.time()))})
    s.get(a.url + "/compile-program", params={"file": stored})
    print("[*] compiling (takes ~30-60 s) ...")
    for _ in range(120):
        time.sleep(2)
        logs = s.get(a.url + "/compilation-logs").text
        if "Compilation finished successfully" in logs:
            print("[+] compiled")
            break
        if "Compilation finished with errors" in logs or "error" in logs.lower() and "finished" in logs.lower():
            sys.exit("[-] compile failed:\n" + logs[-2000:])
    else:
        sys.exit("[-] compile timeout")
    s.get(a.url + "/start_plc")
    time.sleep(2)
    dash = s.get(a.url + "/dashboard").text
    print("[+] PLC status:", "Running" if "Running" in dash else "NOT running (check web UI)")


if __name__ == "__main__":
    main()
