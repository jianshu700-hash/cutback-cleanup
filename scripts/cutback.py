#!/usr/bin/env python3
"""Cutback • local project inventory and reversible quarantine. Python 3.9+."""
import argparse
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
import unicodedata
from contextlib import contextmanager
from pathlib import Path

HOLD = ".cutback-hold"
LIMIT = 64 * 1024 * 1024
QUIET = 30
DIRECTORY = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
REGULAR = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
CACHE = {".render-cache", "render-cache", ".cache", "cache", "缓存"}
FRAMES = {".render-cache", "render-cache", "render-frames", "render_frames", "渲染帧"}
TEMP = {".tmp", ".cache", ".cfa", ".pek", ".mxfproxy"}
IMAGE = {".png", ".jpg", ".jpeg", ".webp", ".exr"}
MEDIA = IMAGE | set(".heic .mov .mp4 .mkv .webm .avi .mxf .wav .m4a .mp3 .flac .aac .gif .tif .tiff .psd .aif .aiff .raw .dng .braw .r3d".split())
METHOD = set(".md .txt .json .jsonl .py .swift .js .jsx .mjs .css .html .ts .tsx .lua .sh .zsh .srt .ass .vtt .yml .yaml .toml .xml .prproj .drp .aep .blend .fcpxml .ps1 .lock .plist .csv".split())
SAFE = re.compile(r"original|source|assets?|素材|原件|原片|原始|源文件|原图|共享|shared|workflow|archive|backup|备份|存档|交付原件|方法|模板|许可|字体|项目文件|脚本|template|license|font|script|node_modules|\.app$|\.fcpbundle$|\.photoslibrary$|\.bundle$|\.git|\.venv|^raw$|^src$|library|documents|downloads|desktop|camera|footage|master|project files")
FINAL = re.compile(r"final|deliver|export|cover|thumbnail|publish|成片|封面|交付|定稿|导出|发布")
FRAME = re.compile(r"(?:[\w-]*?[._-]?)?\d{3,}$")

class Refused(Exception):
    pass

def require(ok, message):
    if not ok:
        raise Refused(message)

def encode(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")

def clean(path):
    return (isinstance(path, str) and bool(path) and not path.startswith("/")
            and "\\" not in path and all(p not in ("", ".", "..") for p in path.split("/"))
            and not any(unicodedata.category(c) in ("Cc", "Cs", "Cf") for c in path))

def classify(path):
    lower = unicodedata.normalize("NFKC", path).casefold()
    tokens = lower.split("/")
    ext = os.path.splitext(tokens[-1])[1]
    # Only the literal parent and suffix can qualify. NFKC may introduce
    # an apparent slash or extension, so use it to protect, never to allow.
    parts = path.lower().split("/")
    parent = parts[-2] if len(parts) > 1 else ""
    base, literal_ext = os.path.splitext(parts[-1])
    if (ext in METHOD or any(SAFE.search(t) for t in tokens)
            or any(t.startswith(".") and t not in CACHE for t in tokens)):
        return "protected"
    if FINAL.search(lower):
        return "deliverable"
    if parent in CACHE and literal_ext in TEMP:
        return "cache"
    if parent in FRAMES and literal_ext in IMAGE and FRAME.fullmatch(base):
        return "render"
    return "media" if ext in MEDIA else "other"

def project(raw):
    path = Path(os.path.abspath(os.path.expanduser(raw)))
    require(not path.is_symlink(), "工程目录不能是符号链接")
    real = path.resolve(strict=True)
    # The macOS system aliases /var and /tmp are safe to canonicalize.
    expected = path
    if sys.platform == "darwin" and path.parts[1:2] in (("tmp",), ("var",)):
        expected = Path("/private", *path.parts[1:])
    require(expected == real, "请直接指定工程的实际路径，不能通过链接访问")
    home = Path.home().resolve()
    broad = {Path(p) for p in ("/", "/Users", "/private", "/private/var", "/private/tmp", "/Volumes", "/opt")}
    broad |= {home} | {home / p for p in ("Desktop","Documents","Downloads","Pictures","Music","Movies","Public","Library")}
    banned = ("/Applications", "/System", "/Library", "/usr", "/bin", "/sbin", "/etc", "/private/etc", "/private/var/db", str(home/"Library"))
    require(real.is_dir() and real not in broad and not os.path.ismount(real)
            and not any(str(real) == p or str(real).startswith(p + "/") for p in banned)
            and not any(p.casefold() in (".git", HOLD) or p.casefold().endswith((".app",".photoslibrary",".fcpbundle")) for p in real.parts)
            and not (real.parent in (Path("/Users"),Path("/Volumes"))),
            "请选择一个具体项目，不可选择系统目录、用户主目录或磁盘根目录")
    return real

def ident(s):
    return [s.st_dev, s.st_ino]

def signature(s):
    return ident(s) + [s.st_mode, s.st_size, s.st_mtime_ns, s.st_nlink]

def regular(s, device):
    return stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_dev == device

@contextmanager
def directory(root, parts, create=False):
    """Walk from an already-open directory without following any links."""
    fd = os.dup(root)
    device = os.fstat(root).st_dev
    try:
        for p in parts:
            require(clean(p) and "/" not in p, "路径不合法")
            if create:
                try:
                    os.mkdir(p, 0o700, dir_fd=fd)
                except FileExistsError:
                    pass
            child = os.open(p, DIRECTORY, dir_fd=fd)
            os.close(fd)
            fd = child
            require(os.fstat(fd).st_dev == device, "不能跨磁盘操作")
        yield fd
    finally:
        os.close(fd)

def scan(root):
    top = os.fstat(root)
    hashed = hashlib.sha256(encode([1, ident(top)]))
    summary = dict(version=1, files=[], gitBytes=0, heldBytes=0, skipped=0)
    selected = {}
    now = time.time_ns()
    def walk(fd, prefix, zone):
        for name in sorted(os.listdir(fd)):
            rel = prefix + name
            try:
                s = os.stat(name, dir_fd=fd, follow_symlinks=False)
                hashed.update(encode([rel, signature(s), s.st_ctime_ns]))
                lower = name.casefold()
                if not clean(name) or s.st_dev != top.st_dev:
                    summary["skipped"] += 1
                    continue
                if stat.S_ISDIR(s.st_mode):
                    new = zone
                    if zone == "git":
                        if lower != "objects":
                            continue
                        new = "objects"
                    elif zone == "project":
                        if lower == ".git":
                            new = "git"
                        elif lower == HOLD:
                            new = "held"
                    with directory(fd, [name]) as nxt:
                        require(ident(os.fstat(nxt)) == ident(s), "扫描时目录发生变化，请重试")
                        walk(nxt, rel + "/", new)
                elif not regular(s, top.st_dev):
                    summary["skipped"] += 1
                elif zone == "objects":
                    summary["gitBytes"] += s.st_size
                elif zone == "held":
                    if not (name == "manifest.json" and rel.count("/") == 2):
                        summary["heldBytes"] += s.st_size
                elif zone == "project" and lower not in (".git", HOLD):
                    kind = classify(rel)
                    eligible = (kind in ("cache","render") and now - s.st_mtime_ns >= QUIET * 10**9
                                and s.st_uid == os.getuid() and not getattr(s, "st_flags", 0) & 0x40000000)
                    hashed.update(encode([rel, kind, eligible]))
                    summary["files"].append(dict(path=rel, bytes=s.st_size, kind=kind, eligible=eligible))
                    if eligible:
                        selected[rel] = signature(s) + [s.st_ctime_ns]
            except OSError:
                summary["skipped"] += 1
                hashed.update(encode(["unreadable",rel]))
    walk(root, "", "project")
    summary["fingerprint"] = hashed.hexdigest()
    return summary, selected

def read_json(parent, name):
    fd = os.open(name, REGULAR, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_size <= LIMIT, "清单必须是独立的小型普通文件")
        data = stream.read(LIMIT + 1)
        require(len(data) <= LIMIT, "清单过大，请分批处理")
        return data, json.loads(data.decode("utf-8"))

def selection(raw, root_path, digest):
    f = Path(raw).expanduser()
    require(not f.is_symlink() and root_path not in f.resolve(strict=True).parents, "选择清单请保存到工程外，不能使用链接")
    _, obj = read_json(None, str(f))
    require(isinstance(obj, dict) and set(obj) == {"version","fingerprint","paths"}
            and type(obj["version"]) is int and obj["version"] == 1 and obj["fingerprint"] == digest, "清单版本或快照指纹不符")
    paths = obj["paths"]
    require(isinstance(paths,list) and paths and all(clean(p) for p in paths)
            and len(set(paths)) == len(paths), "选择清单含空值、重复或非法路径")
    return sorted(paths)

def move(source, name, dest):
    """Kernel-enforced collision handling. No copy-and-delete fallback."""
    libc = ctypes.CDLL(None, use_errno=True)
    key = os.fsencode(name)
    if sys.platform == "darwin":
        result = libc.renameatx_np(source,key,dest,key,4)  # RENAME_EXCL
    elif sys.platform.startswith("linux") and hasattr(libc, 'renameat2'):
        result = libc.renameat2(source,key,dest,key,1)     # RENAME_NOREPLACE
    else:
        raise Refused("当前平台不支持防覆盖移动")
    if result:
        raise OSError(ctypes.get_errno(), "原子移动失败")

def stat_at(fd, name):
    try:
        return os.stat(name, dir_fd=fd, follow_symlinks=False)
    except FileNotFoundError:
        return None

def transfer(source, target, rel, expected, restore=False, preview=False):
    *parents, name = rel.split("/")
    with directory(source,parents) as src, directory(target,parents,create=not (restore or preview)) as dst:
        s = stat_at(src,name)
        d = stat_at(dst,name)
        if restore and s is None and d is not None and signature(d) == expected[:-1]:
            return False
        require(d is None, "目标已有同名文件，已停止以免覆盖")
        require(s is not None and regular(s,os.fstat(source).st_dev)
                and signature(s) == expected[:-1] and (restore or s.st_ctime_ns == expected[-1]), "文件变化，已停止")
        fd = os.open(name, REGULAR, dir_fd=src)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(os.fstat(fd) == s and os.fstat(fd).st_mtime_ns == s.st_mtime_ns, "文件正在变化")
            if not preview:
                move(src,name,dst)
                require(signature(os.fstat(fd)) == signature(s) and signature(os.stat(name,dir_fd=dst,follow_symlinks=False)) == signature(s),
                        "移动期间检测到变动，请检查批次")
        finally:
            os.close(fd)
        return True

def hold(args, root_path, root):
    paths = selection(args.selection, root_path, args.confirm)
    report, allowed = scan(root)
    require(report["fingerprint"] == args.confirm, "项目已变化或指纹不符，请重新扫描")
    require(all(p in allowed for p in paths), "仅能隔离已静置且明确可选的文件")
    items = [[p,allowed[p]] for p in paths]
    doc = encode(dict(version=1,root=ident(os.fstat(root)),nonce=secrets.token_hex(12),items=items))
    require(len(doc)<=LIMIT, "批次过大，请分批处理")
    batch = hashlib.sha256(doc).hexdigest()
    # Do not create empty batches when an existing lock already rules out
    # a move. Recheck the same conditions inside transfer before renaming.
    for path, sig in items:
        *parents, name = path.split("/")
        with directory(root, parents) as source:
            fd = os.open(name, REGULAR, dir_fd=source)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                st = os.fstat(fd)
                require(signature(st)+[st.st_ctime_ns] == sig, "文件已变化，请重新扫描")
            finally:
                os.close(fd)
    with directory(root,[HOLD],True) as pool:
        os.mkdir(batch,0o700,dir_fd=pool)
        with directory(pool,[batch]) as work:
            # Prepare every parent before moving the first item. A retry of
            # restore can then distinguish untouched paths after interruption.
            with directory(work,["files"],True) as dst:
                for rel, sig in items:
                    with directory(dst,rel.split("/")[:-1],True):
                        pass
                    transfer(root,dst,rel,sig,preview=True)
            fd = os.open("manifest.json",os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600,dir_fd=work)
            with os.fdopen(fd,"wb") as out:
                out.write(doc)
                out.flush()
                os.fsync(fd)
            args.started = batch
            with directory(work,["files"]) as dst:
                for rel, signature_ in items:
                    transfer(root,dst,rel,signature_)
    return dict(batch=batch,count=len(items),bytes=sum(sig[3] for _,sig in items))

def restore(args, root):
    batch = args.batch
    require(re.fullmatch("[0-9a-f]{64}",batch), "批次号格式不正确")
    with directory(root,[HOLD,batch]) as work:
        raw, obj = read_json(work,"manifest.json")
        require(hashlib.sha256(raw).hexdigest() == batch and isinstance(obj,dict)
                and obj.get("version")==1 and obj.get("root")==ident(os.fstat(root)), "批次已改变或不属于此工程")
        items = obj["items"]
        require(isinstance(items,list) and len(items)>0, "清单为空")
        for rel,sig in items:
            require(clean(rel) and classify(rel) in ("cache","render")
                    and HOLD not in rel.casefold().split("/") and len(sig)==7 and sig[0]==os.fstat(root).st_dev,
                    "无效的批次内容")
        with directory(work,["files"]) as src:
            ready = [(p,s) for p,s in items if transfer(src,root,p,s,restore=True,preview=True)]
            for path,sig in ready:
                transfer(src,root,path,sig,restore=True)
    return dict(batch=batch,count=len(ready),bytes=sum(sig[3] for _,sig in ready))

def main():
    parser=argparse.ArgumentParser(description="只读盘点视频工程，按清单隔离或还原可重建文件")
    cmds=parser.add_subparsers(dest="action",required=True)
    for name in ("scan","hold","restore"):
        cmd=cmds.add_parser(name)
        cmd.add_argument("root",metavar="ROOT")
        if name=="hold":
            cmd.add_argument("--selection",required=True)
            cmd.add_argument("--confirm",required=True)
        if name=="restore":
            cmd.add_argument("--batch",required=True)
    args=parser.parse_args()
    try:
        real=project(args.root)
        root=os.open(real,DIRECTORY)
        try:
            if args.action=="scan":
                data=scan(root)[0]
            else:
                fcntl.flock(root,fcntl.LOCK_EX | fcntl.LOCK_NB)
                data=hold(args,real,root) if args.action=="hold" else restore(args,root)
            print(encode(data).decode("ascii"))
        finally:
            os.close(root)
        return 0
    except (OSError,Refused,ValueError,KeyError,TypeError,RuntimeError) as exc:
        message=str(exc) if isinstance(exc,Refused) else "无法继续，请检查路径、权限、文件占用或清单格式"
        error={"error":message}
        if isinstance(exc,OSError):
            error["code"]=errno.errorcode.get(exc.errno,"IO")
        if getattr(args,"started",None):
            error["batch"]=args.started
            error["partial"]=True
        print(json.dumps(error,ensure_ascii=False),file=sys.stderr)
        return 2

if __name__=="__main__":
    sys.exit(main())
