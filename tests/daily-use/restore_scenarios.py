# SPDX-FileCopyrightText: PassReach contributors
# SPDX-License-Identifier: MPL-2.0
"""Restore scenarios with the real programs (cargo build -p pr-cli -p pr-server -p pr-admin).

Usage: python3 tests/daily-use/restore_scenarios.py [trial] [kit] [joined] [late] [ghost]
Prints PASS or FAIL per scenario; exit code 1 when one fails.
"""
import os, re, subprocess, sys, time, socket, json, uuid, signal
W=os.path.realpath(os.path.join(os.path.dirname(__file__),"../.."))
BIN=os.environ.get("BIN",W+"/target/debug")
CLI,SRV,ADM=f"{BIN}/passreach",f"{BIN}/passreachd",f"{BIN}/passreach-admin"
PW="correct horse battery staple"
import atexit
procs=[]
atexit.register(lambda:[p.kill() for p in procs if p.poll() is None])
def port():
    s=socket.socket(); s.bind(("127.0.0.1",0)); p=s.getsockname()[1]; s.close(); return p
class Srv:
    def __init__(s,d,p=None,args=(),limits=False):
        s.d=d; s.p=p or port(); s.args=list(args); s.limits=limits; s.proc=None
    def start(s,invite=False):
        s.log=open(s.d+".log","ab")
        s.proc=subprocess.Popen([SRV,"--data",s.d,"--port",str(s.p)]+([] if s.limits else ["--no-rate-limits"])+(["--new-invite"] if invite else [])+s.args,stdout=subprocess.PIPE,stderr=s.log,text=True)
        procs.append(s.proc); link=None
        for l in s.proc.stdout:
            if l.startswith("link"): link=l.split(None,1)[1].strip()
            if l.startswith("Ctrl-C"): break
        if s.proc.poll() is not None: raise Exception("server died")
        return link
    def stop(s):
        if s.proc: s.proc.terminate(); s.proc.wait(); s.proc=None
    def kill(s): s.proc.kill(); s.proc.wait(); s.proc=None
class Dev:
    def __init__(s,d,env=None): s.d=d; s.env={**os.environ,"LC_ALL":"C","PASSREACH_DEBUG":"1",**(env or {})}
    def __call__(s,*a,inp=None,ok=True,pw=PW,show=False,t=300):
        if inp is None: inp=""
        r=subprocess.run([CLI,"--data-dir",s.d,"--lang","en",*a],input=(pw+"\n" if pw else "")+inp,capture_output=True,text=True,timeout=t,env=s.env)
        if show or (ok and r.returncode): print("$",*a,"->",r.returncode,"\n"+r.stdout[-2500:],r.stderr[-1500:],flush=True)
        if ok is True and r.returncode: raise SystemExit(f"FAILED {a}")
        return r
    def ls(s,**k): return json.loads(s("ls","--json",**k).stdout)
def kit(out): return re.search(r"passreach:kit\?\S+",out).group(0)
def pair(a,b,name="phone",pw=PW):
    A=subprocess.Popen([CLI,"--data-dir",a.d,"--lang","en","pair","start"],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    A.stdin.write(pw+"\n"); A.stdin.flush(); link=None
    for l in A.stdout:
        if l.strip().startswith("passreach:pair?"): link=l.strip(); break
    assert link,A.stderr.read()
    lf=b.d+".link"; open(lf,"w").write(link)
    B=subprocess.Popen([CLI,"--data-dir",b.d,"--lang","en","pair","join","--link-file",lf,"--device-name",name],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,bufsize=1)
    for l in B.stdout:
        if l.startswith("Safety number:"): sb=l; break
    B.stdin.write("y\n"); B.stdin.flush()
    for l in A.stdout:
        if l.startswith("Safety number:"): sa=l; break
    assert sa==sb
    A.stdin.write("y\n"+pw+"\n"); A.stdin.flush()
    oa,ea=A.communicate(timeout=120); ob,eb=B.communicate(timeout=120)
    assert A.returncode==0 and B.returncode==0,(oa,ea,ob,eb)
    return oa,ob
import tempfile, shutil
os.makedirs(W+"/target",exist_ok=True)
def world():
    T=tempfile.mkdtemp(prefix="pr-daily-",dir=W+"/target"); s=Srv(T+"/srv"); link=s.start(True)
    a,b,c=[Dev(T+"/"+x) for x in "abc"]
    open(T+"/kit","w").write(kit(a("init",link,"--yes","--device-name","laptop",inp="saved\n").stdout))
    b("login","--kit-file",T+"/kit","--device-name","phone"); c("login","--kit-file",T+"/kit","--device-name","third")
    a("add","One","--username","u",inp="pw\n"); b("sync"); c("sync")
    subprocess.run([SRV,"backup-key","--out",T+"/k"],check=True,capture_output=True); return T,s,a,b,c
def backup(T): subprocess.run([SRV,"backup","--data",T+"/srv","--key",T+"/k","--out",T+"/bk"],check=True,capture_output=True)
def restore(T,to): subprocess.run([SRV,"restore","--from",T+"/bk","--key",T+"/k","--data",T+to],check=True,capture_output=True)
def swap(T,s): s.stop(); shutil.move(T+"/srv",T+"/old"); restore(T,"/srv"); s.start()
def names(d): return {i["name"] for i in d.ls()}

def trial():
    "handbook ch. 12 section 5: sign in at a trial copy with the changed kit link"
    T,s,*_=world(); backup(T); restore(T,"/trial"); subprocess.run([ADM,"--data",T+"/trial","accounts","reopen","all","--yes"],check=True,capture_output=True); t=Srv(T+"/trial"); t.start()
    k=open(T+"/kit").read().replace(str(s.p),str(t.p)); open(T+"/kit2","w").write(k)
    r=Dev(T+"/t")("login","--kit-file",T+"/kit2",ok=None); s.stop(); t.stop(); return r.returncode==0,r.stderr[-300:]
def kit_():
    "the kit still signs in after a restore when a revoked device connects first"
    T,s,a,b,c=world(); backup(T)
    a("devices","revoke","third","--yes","--out",T+"/kitnew",inp=PW+"\n"); c("ls",ok=None)
    swap(T,s); c("sync",ok=None)
    for _ in range(3): a("sync",ok=None); b("sync",ok=None)
    a("after-restore","confirm","--yes")
    r=Dev(T+"/n")("login","--kit-file",T+"/kitnew",ok=None); s.stop(); return r.returncode==0,r.stderr[-300:]
def joined():
    "a device that joined with the recovery code after the backup syncs again after a restore"
    T,s,a,b,c=world(); rc=re.search(r"RC-[A-Z0-9-]+",a("recovery-code","create",inp=PW+"\n").stdout).group(0); b("sync"); c("sync"); backup(T)
    x=Dev(T+"/x"); x("recover","--kit-file",T+"/kit",pw=None,inp=f"{rc}\n{PW}\n{PW}\n"); x("add","FromX","--username","u",inp="pw\n"); x("sync")
    swap(T,s)
    for _ in range(3): r=[d("sync",ok=None) for d in (a,b,c,x)][-1]
    a("after-restore","confirm","--yes"); r=x("sync",ok=None); a("sync")
    got=names(a); s.stop(); return r.returncode==0 and "FromX" in got,f"laptop has {sorted(got)}; x: {r.stderr[-300:]}"
def late():
    "a device added after the backup and forgotten at the confirmation brings its changes over"
    T,s,a,b,c=world(); backup(T); x=Dev(T+"/x"); x("login","--kit-file",T+"/kit","--device-name","new"); x("add","FromX","--username","u",inp="pw\n"); x("sync")
    swap(T,s)
    for d in (a,b,c,a): d("sync",ok=None)
    shown=a("after-restore").stdout; a("add","Waits","--username","u",inp="pw\n",ok=None); waits="Waits" in names(a)
    a("after-restore","confirm","--yes"); a("add","After","--username","u",inp="pw\n"); a("sync")
    refused=x("sync",ok=None); readable="FromX" in names(x); hint=x("after-restore").stdout
    x("after-restore","bring-over",inp=PW+"\n"); x("sync"); a("sync"); want={"One","FromX","Waits","After"}
    ok=("The backup was made on" in shown and waits and refused.returncode!=0 and "after-restore" in refused.stderr and readable and "bring-over" in hint and names(a)==want==names(x))
    s.stop(); return ok,f"{shown}\n{refused.stderr}\n{hint}\n{names(a)} {names(x)}"
def ghost():
    "a device nobody has is named, given up and removed, all in the CLI"
    T,s,a,b,c=world(); backup(T); swap(T,s)
    for d in (a,b,a): d("sync",ok=None)
    shown=a("after-restore").stdout; no=a("after-restore","confirm","--yes",ok=None)
    a("after-restore","confirm","--lost","third","--yes"); a("add","After","--username","u",inp="pw\n"); a("sync"); b("sync")
    a("devices","revoke","third","--yes","--out",T+"/kitnew",inp=PW+"\n"); b("sync")
    ok="still missing" in shown and no.returncode!=0 and "third" in no.stderr and "After" in names(b)
    s.stop(); return ok,f"{shown}\n{no.stderr}"
bad=0
for n in sys.argv[1:] or ["trial","kit","joined","late","ghost"]:
    f={"trial":trial,"kit":kit_,"joined":joined,"late":late,"ghost":ghost}[n]; ok,why=f(); bad|=not ok; print("PASS" if ok else "FAIL",n,"-",f.__doc__,"\n    ",why.strip().replace("\n"," | "))
sys.exit(bad)
