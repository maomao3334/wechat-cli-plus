"""macOS 密钥提取 — 内存扫描（≤ 4.1.8）+ LLDB PBKDF2 断点捕获（4.1.9+）"""

import codecs
import ctypes
import ctypes.util
import functools
import hashlib
import hmac as hmac_mod
import json
import os
import platform
import plistlib
import re
import select
import shutil
import signal
import struct
import subprocess
import tempfile
import time

from .common import (
    KEY_SZ,
    PAGE_SZ,
    SALT_SZ,
    collect_db_files,
    cross_verify_keys,
    save_results,
    scan_memory_for_keys,
    verify_enc_key,
)

print = functools.partial(print, flush=True)

_KERN_SUCCESS = 0
_VM_REGION_BASIC_INFO_64 = 9
_VM_REGION_BASIC_INFO_COUNT_64 = 9
_VM_PROT_READ = 0x01
_VM_PROT_WRITE = 0x02
_CHUNK_SIZE = 2 * 1024 * 1024
_CHUNK_OVERLAP = 256
_DEFAULT_LLDB_TIMEOUT = 180

# CommonCrypto CCPseudoRandomAlgorithm 枚举值
_CC_PRF_TO_HASHLIB = {
    1: "sha1",
    3: "sha256",
    5: "sha512",
}


class _VMRegionBasicInfo64(ctypes.Structure):
    _pack_ = 4
    _fields_ = [
        ("protection", ctypes.c_int32),
        ("max_protection", ctypes.c_int32),
        ("inheritance", ctypes.c_uint32),
        ("shared", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("offset", ctypes.c_uint64),
        ("behavior", ctypes.c_int32),
        ("user_wired_count", ctypes.c_uint16),
    ]


def _get_libsystem():
    lib = ctypes.CDLL(ctypes.util.find_library("System"))
    lib.mach_task_self.restype = ctypes.c_uint32
    lib.task_for_pid.argtypes = [ctypes.c_uint32, ctypes.c_int32, ctypes.POINTER(ctypes.c_uint32)]
    lib.task_for_pid.restype = ctypes.c_int32
    lib.mach_vm_region.argtypes = [
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.c_int32,
        ctypes.POINTER(_VMRegionBasicInfo64),
        ctypes.POINTER(ctypes.c_uint32),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.mach_vm_region.restype = ctypes.c_int32
    lib.mach_vm_read.argtypes = [
        ctypes.c_uint32,
        ctypes.c_uint64,
        ctypes.c_uint64,
        ctypes.POINTER(ctypes.c_uint64),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.mach_vm_read.restype = ctypes.c_int32
    lib.mach_vm_deallocate.argtypes = [ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64]
    lib.mach_vm_deallocate.restype = ctypes.c_int32
    return lib


def _verify_enc_key_macos(enc_key, db_page1):
    """优先使用 SQLCipher 4 (HMAC-SHA512, 2 轮) 验证，失败时回退到通用验证。"""
    salt = db_page1[:SALT_SZ]
    mac_salt = bytes(b ^ 0x3A for b in salt)
    try:
        mac_key = hashlib.pbkdf2_hmac("sha512", enc_key, mac_salt, 2, dklen=KEY_SZ)
        hmac_data = db_page1[SALT_SZ: PAGE_SZ - 80 + 16]
        stored_hmac = db_page1[PAGE_SZ - 64: PAGE_SZ]
        hm = hmac_mod.new(mac_key, hmac_data, hashlib.sha512)
        hm.update(struct.pack("<I", 1))
        if hm.digest() == stored_hmac:
            return True
    except Exception:
        pass
    return verify_enc_key(enc_key, db_page1)


def _get_original_entitlements(app_path):
    """提取 app 当前的签名 entitlements，返回 dict 或 None。"""
    try:
        result = subprocess.run(
            ["codesign", "-d", "--entitlements", ":-", app_path],
            capture_output=True,
            timeout=15,
        )
        if result.returncode == 0 and result.stdout:
            return plistlib.loads(result.stdout)
    except Exception:
        pass
    return None


def _build_entitlements_xml(app_path):
    """构建 entitlements：保留原有权限 + 添加 get-task-allow。"""
    entitlements = _get_original_entitlements(app_path)
    if entitlements is None:
        entitlements = {}

    entitlements["com.apple.security.get-task-allow"] = True

    return plistlib.dumps(entitlements, fmt=plistlib.FMT_XML)


def _resign_wechat():
    """Re-sign WeChat: 保留原有 entitlements，仅添加 get-task-allow。"""
    wechat_paths = [
        "/Applications/WeChat.app",
        os.path.expanduser("~/Applications/WeChat.app"),
    ]
    wechat_app = None
    for p in wechat_paths:
        if os.path.isdir(p):
            wechat_app = p
            break

    if wechat_app is None:
        return False, "未找到 WeChat.app（已搜索 /Applications 和 ~/Applications）"

    print(f"\n[*] 检测到 task_for_pid 权限不足，正在对微信重新签名...")
    print(f"    目标: {wechat_app}")

    try:
        ent_data = _build_entitlements_xml(wechat_app)
    except Exception as e:
        return False, f"提取微信原始权限失败: {e}"

    ent_fd, ent_path = tempfile.mkstemp(suffix=".plist")
    try:
        with os.fdopen(ent_fd, "wb") as f:
            f.write(ent_data)

        result = subprocess.run(
            ["codesign", "--force", "--sign", "-", "--entitlements", ent_path, wechat_app],
            capture_output=True,
            text=True,
            timeout=60,
        )
    finally:
        os.unlink(ent_path)

    if result.returncode != 0:
        return False, f"codesign 失败: {result.stderr.strip()}"

    print("[+] 签名完成（已保留微信原有权限，仅添加调试访问权限）。")
    print("[+] 请重新启动微信后再执行 init。")
    print("[!] 注意：如果微信自动更新，可能需要重新签名。")
    return True, None


def _raise_resign_error():
    print("\n[!] task_for_pid 失败：macOS 安全策略阻止了进程内存访问。")
    print("[!] 需要对微信重新签名以允许调试访问（不影响微信正常功能）。")

    ok, err = _resign_wechat()
    if ok:
        raise RuntimeError(
            "已对微信重新签名（保留原有权限）。请执行以下步骤后重试：\n"
            "  1. 退出微信（完全退出，不是最小化）\n"
            "  2. 重新打开微信并登录\n"
            "  3. 再次执行: sudo wechat-cli init"
        )
    raise RuntimeError(
        f"自动签名失败: {err}\n"
        "请手动执行以下命令后重试：\n"
        "  # 1. 提取微信原有权限\n"
        "  codesign -d --entitlements wechat_ent.plist /Applications/WeChat.app\n"
        "  # 2. 用 PlistBuddy 添加 get-task-allow\n"
        '  /usr/libexec/PlistBuddy -c "Add :com.apple.security.get-task-allow bool true" wechat_ent.plist\n'
        "  # 3. 重新签名\n"
        "  codesign --force --sign - --entitlements wechat_ent.plist /Applications/WeChat.app\n"
        "  # 4. 清理\n"
        "  rm wechat_ent.plist\n"
        "然后重启微信，再执行: sudo wechat-cli init"
    )


def _find_wechat_pids():
    try:
        r = subprocess.run(["pgrep", "-x", "WeChat"], capture_output=True, text=True, timeout=5)
        return [int(p) for p in r.stdout.split() if p.strip().isdigit()]
    except Exception:
        return []


def _task_for_pid(lib, pid):
    task = ctypes.c_uint32(0)
    kr = lib.task_for_pid(lib.mach_task_self(), ctypes.c_int32(pid), ctypes.byref(task))
    if kr != _KERN_SUCCESS:
        return None, kr
    return task.value, _KERN_SUCCESS


def _enum_rw_regions(lib, task):
    regions = []
    addr = ctypes.c_uint64(0)
    size = ctypes.c_uint64(0)
    info = _VMRegionBasicInfo64()
    info_count = ctypes.c_uint32(_VM_REGION_BASIC_INFO_COUNT_64)
    obj_name = ctypes.c_uint32(0)

    while True:
        kr = lib.mach_vm_region(
            ctypes.c_uint32(task),
            ctypes.byref(addr),
            ctypes.byref(size),
            ctypes.c_int32(_VM_REGION_BASIC_INFO_64),
            ctypes.byref(info),
            ctypes.byref(info_count),
            ctypes.byref(obj_name),
        )
        if kr != _KERN_SUCCESS:
            break

        reg_size = size.value
        if reg_size == 0:
            addr.value += 1
            continue

        rw = _VM_PROT_READ | _VM_PROT_WRITE
        if (info.protection & rw) == rw and reg_size < 500 * 1024 * 1024:
            regions.append((addr.value, reg_size))

        nxt = addr.value + reg_size
        if nxt <= addr.value:
            break
        addr.value = nxt

    return regions


def _read_memory(lib, task, addr, size):
    data_ptr = ctypes.c_uint64(0)
    data_len = ctypes.c_uint32(0)
    kr = lib.mach_vm_read(
        ctypes.c_uint32(task),
        ctypes.c_uint64(addr),
        ctypes.c_uint64(size),
        ctypes.byref(data_ptr),
        ctypes.byref(data_len),
    )
    if kr != _KERN_SUCCESS:
        return None
    try:
        return ctypes.string_at(data_ptr.value, data_len.value)
    finally:
        lib.mach_vm_deallocate(lib.mach_task_self(), data_ptr.value, data_len.value)


def _scan_memory_raw_keys(pids, db_files, salt_to_dbs, key_map, remaining_salts):
    """扫描微信可读可写内存中的明文 x'<key><salt>' 密钥（微信 ≤ 4.1.8）。

    Returns:
        int: 成功获取 task port 的进程数（0 表示 task_for_pid 全部失败）。
    """
    lib = _get_libsystem()
    hex_re = re.compile(rb"x'([0-9a-fA-F]{64,192})'")
    task_ok_count = 0
    total_scanned = 0
    t0 = time.time()

    for pid_val in pids:
        if not remaining_salts:
            break
        task, kr = _task_for_pid(lib, pid_val)
        if task is None:
            print(f"[WARN] PID={pid_val} task_for_pid 失败 (kr={kr})")
            continue

        task_ok_count += 1
        regions = _enum_rw_regions(lib, task)
        total_mb = sum(s for _, s in regions) / 1024 / 1024
        print(f"[*] 扫描内存 PID={pid_val} ({total_mb:.0f}MB, {len(regions)} 区域)...")

        for base, reg_size in regions:
            if not remaining_salts:
                break
            offset = 0
            tail = b""
            tail_base = base
            while offset < reg_size and remaining_salts:
                cur_sz = min(_CHUNK_SIZE, reg_size - offset)
                chunk = _read_memory(lib, task, base + offset, cur_sz)
                if chunk:
                    total_scanned += len(chunk)
                    data_base = tail_base if tail else base + offset
                    data = tail + chunk
                    if b"x'" in data or b"X'" in data:
                        scan_memory_for_keys(
                            data.lower(), hex_re, db_files, salt_to_dbs,
                            key_map, remaining_salts, data_base, pid_val, print,
                        )
                    tail = data[-_CHUNK_OVERLAP:]
                    tail_base = data_base + max(0, len(data) - len(tail))
                else:
                    tail = b""
                    tail_base = base + offset + cur_sz
                offset += cur_sz

    print(f"[*] 内存扫描完成 ({time.time() - t0:.1f}s, 已扫描 {total_scanned / 1024 / 1024:.0f}MB)")
    return task_ok_count


def _passphrase_file_path(output_path):
    return os.path.join(os.path.dirname(os.path.abspath(output_path)), "wechat-passphrase.json")


def _load_passphrase(path):
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        ph = data.get("passphrase")
        if not ph or len(ph) != 64:
            return None
        bytes.fromhex(ph)
        prf_name = data.get("prf", "sha512")
        rounds = int(data.get("rounds", 256000))
        return ph, prf_name, rounds
    except (FileNotFoundError, json.JSONDecodeError, ValueError, TypeError):
        return None


def _save_passphrase(path, passphrase_hex, prf_name, rounds):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(
            {"passphrase": passphrase_hex, "prf": prf_name, "rounds": rounds},
            f,
            indent=2,
        )
    os.chmod(path, 0o600)
    sudo_uid = os.environ.get("SUDO_UID")
    sudo_gid = os.environ.get("SUDO_GID")
    if sudo_uid and sudo_gid and os.geteuid() == 0:
        try:
            os.chown(path, int(sudo_uid), int(sudo_gid))
        except OSError:
            pass


def _derive_keys_from_passphrase(passphrase, db_files, salt_to_dbs, prf_name="sha512", rounds=256000):
    """使用 PBKDF2 从 passphrase 派生各数据库密钥并做 HMAC 校验。"""
    key_map = {}
    salts = list(salt_to_dbs.keys())
    total = len(salts)
    print(f"[*] 正在通过 PBKDF2-{prf_name.upper()} ({rounds} 轮) 派生并校验 {total} 个 salt...")
    for idx, salt_hex in enumerate(salts):
        salt = bytes.fromhex(salt_hex)
        enc_key = hashlib.pbkdf2_hmac(prf_name, passphrase, salt, rounds, dklen=KEY_SZ)
        for _rel, _path, _sz, s, page1 in db_files:
            if s == salt_hex and _verify_enc_key_macos(enc_key, page1):
                key_map[salt_hex] = enc_key.hex()
                break
        if (idx + 1) % 5 == 0 or idx == total - 1:
            print(f"  PBKDF2 派生进度: {idx + 1}/{total} ({len(key_map)} 个验证通过)")
    return key_map


def _parse_lldb_capture(output):
    """从 lldb 输出中解析 (passphrase_hex, prf_name, rounds)。"""
    hex_bytes = []
    prf_val = None
    rounds_val = None

    for line in output.splitlines():
        m_byte = re.match(r"\s*0x[0-9a-fA-F]+:\s+((?:0x[0-9a-fA-F]{2}\s*)+)$", line)
        if m_byte:
            hex_bytes.extend(re.findall(r"0x([0-9a-fA-F]{2})", m_byte.group(1)))
            continue

        m_reg = re.search(r"\b(?:x5|r9)\s*=\s*0x([0-9a-fA-F]+)", line)
        if m_reg:
            prf_val = int(m_reg.group(1), 16)
            continue

        m_rounds_reg = re.search(r"\b(?:w6|x6)\s*=\s*0x([0-9a-fA-F]+)", line)
        if m_rounds_reg:
            rounds_val = int(m_rounds_reg.group(1), 16) & 0xFFFFFFFF
            continue

        # x86_64: memory read --size 4 --count 1 --format u $rsp+8 -> 0x...: 256000
        m_rounds_mem = re.match(r"\s*0x[0-9a-fA-F]+:\s+(\d+)\s*$", line)
        if m_rounds_mem:
            rounds_val = int(m_rounds_mem.group(1))

    if len(hex_bytes) < 32:
        return None

    passphrase_hex = "".join(hex_bytes[:32]).lower()
    prf_name = _CC_PRF_TO_HASHLIB.get(prf_val, "sha512")
    rounds = rounds_val if rounds_val and rounds_val > 2 else 256000
    return passphrase_hex, prf_name, rounds


def _terminate_process_group(proc, pgid):
    """仅终止本次启动的 LLDB 进程组，避免误杀系统内其他用户的调试器会话。"""
    for sig, wait_timeout in ((signal.SIGTERM, 2), (signal.SIGKILL, 2)):
        if proc.poll() is not None:
            break
        try:
            os.killpg(pgid, sig)
        except OSError:
            try:
                proc.send_signal(sig)
            except OSError:
                pass
        try:
            proc.wait(timeout=wait_timeout)
        except subprocess.TimeoutExpired:
            continue


def _capture_passphrase_lldb(pid, timeout=_DEFAULT_LLDB_TIMEOUT):
    """通过 LLDB 在 CCKeyDerivationPBKDF 下断点捕获 32 字节 passphrase。"""
    if not shutil.which("lldb"):
        raise RuntimeError(
            "未检测到 lldb，无法在微信 4.1.9+ 上捕获密钥。\n"
            "请先安装 Xcode Command Line Tools: xcode-select --install"
        )

    machine = platform.machine()
    if machine in ("arm64", "aarch64"):
        script = (
            "settings set target.preload-symbols false\n"
            f"process attach -p {pid}\n"
            "breakpoint set --skip-prologue false -n CCKeyDerivationPBKDF -c '$x2 == 32 && $w6 > 2'\n"
            "breakpoint command add 1\n"
            "register read x5 w6\n"
            "memory read --size 1 --count 32 --format x $x1\n"
            "detach\n"
            "DONE\n"
            "process continue\n"
        )
    elif machine == "x86_64":
        script = (
            "settings set target.preload-symbols false\n"
            f"process attach -p {pid}\n"
            "breakpoint set --skip-prologue false -n CCKeyDerivationPBKDF -c '$rdx == 32 && *(unsigned int *)($rsp + 8) > 2'\n"
            "breakpoint command add 1\n"
            "register read r9\n"
            "memory read --size 4 --count 1 --format u $rsp+8\n"
            "memory read --size 1 --count 32 --format x $rsi\n"
            "detach\n"
            "DONE\n"
            "process continue\n"
        )
    else:
        raise RuntimeError(f"不支持的 macOS 架构: {machine}")

    env = os.environ.copy()
    env["TERM"] = "dumb"

    proc = subprocess.Popen(
        ["lldb"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        text=False,
        start_new_session=True,
        env=env,
    )
    pgid = proc.pid
    stdout_fd = proc.stdout.fileno()
    os.set_blocking(stdout_fd, False)
    decoder = codecs.getincrementaldecoder("utf-8")("replace")

    buf = ""
    captured = None
    attach_err = None
    eof = False
    deadline = time.time() + timeout

    try:
        try:
            proc.stdin.write(script.encode("utf-8"))
            proc.stdin.flush()
        except BrokenPipeError:
            pass

        while time.time() < deadline and not eof:
            wait_sec = min(1.0, max(0.05, deadline - time.time()))
            r, _, _ = select.select([stdout_fd], [], [], wait_sec)
            if r:
                while True:
                    try:
                        chunk = os.read(stdout_fd, 4096)
                    except BlockingIOError:
                        break
                    if not chunk:
                        eof = True
                        buf += decoder.decode(b"", final=True)
                        break
                    buf += decoder.decode(chunk, final=False)

                err_idx = buf.find("error: attach failed")
                if err_idx >= 0 and ("\n" in buf[err_idx:] or eof):
                    attach_err = buf[err_idx:].splitlines()[0].strip()
                    break

                captured = _parse_lldb_capture(buf)
                if captured:
                    break
            elif proc.poll() is not None:
                break
    finally:
        # 优雅通知 lldb detach 并退出，避免微信停留在 SIGSTOP 状态
        try:
            if proc.poll() is None and proc.stdin:
                cmd = b"quit\n" if captured else b"process interrupt\ndetach\nquit\n"
                proc.stdin.write(cmd)
                proc.stdin.flush()
                proc.stdin.close()
        except Exception:
            pass
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            _terminate_process_group(proc, pgid)
        try:
            proc.stdout.close()
        except Exception:
            pass

    if attach_err:
        if "Not allowed" in attach_err or "permission" in attach_err.lower():
            _raise_resign_error()
        raise RuntimeError(f"LLDB 附加微信进程失败: {attach_err}")

    if not captured:
        captured = _parse_lldb_capture(buf)
    if not captured:
        raise RuntimeError(
            f"在 {timeout}s 内未捕获到密钥。\n"
            "请确认在等待期间于微信内执行了「退出登录 → 重新登录」（或从登录界面点击登录）。"
        )
    return captured


def extract_keys(db_dir, output_path, pid=None):
    """提取 macOS 微信数据库密钥并保存到 output_path。"""
    print("=" * 60)
    print("  提取 macOS 微信数据库密钥")
    print("=" * 60)

    db_files, salt_to_dbs = collect_db_files(db_dir)
    if not db_files:
        raise RuntimeError(f"在 {db_dir} 未找到可解密的 .db 文件")

    print(f"\n找到 {len(db_files)} 个数据库, {len(salt_to_dbs)} 个不同的 salt")
    for salt_hex, dbs in sorted(salt_to_dbs.items(), key=lambda x: len(x[1]), reverse=True):
        print(f"  salt {salt_hex}: {', '.join(dbs)}")

    passphrase_path = _passphrase_file_path(output_path)

    # 1. 优先尝试已缓存的 passphrase（适用于微信 4.1.9+ 二次初始化/新增库）
    cached = _load_passphrase(passphrase_path)
    if cached:
        ph_hex, prf_name, rounds = cached
        print(f"\n[*] 发现已缓存 passphrase ({passphrase_path})，尝试直接派生...")
        key_map = _derive_keys_from_passphrase(
            bytes.fromhex(ph_hex), db_files, salt_to_dbs, prf_name=prf_name, rounds=rounds
        )
        if key_map:
            cross_verify_keys(db_files, salt_to_dbs, key_map, print)
            return save_results(db_files, salt_to_dbs, key_map, output_path, print)
        print("[!] 已缓存 passphrase 与当前账号数据库不匹配，继续重新提取...")

    # 2. 检查运行中的微信进程并先尝试内存扫描（兼容微信 ≤ 4.1.8，并校验 task_for_pid 权限）
    pids = [pid] if pid is not None else _find_wechat_pids()
    if not pids:
        raise RuntimeError("未检测到运行中的微信进程，请先打开微信后重试")

    key_map = {}
    remaining_salts = set(salt_to_dbs.keys())
    task_ok_count = _scan_memory_raw_keys(pids, db_files, salt_to_dbs, key_map, remaining_salts)

    if task_ok_count == 0:
        _raise_resign_error()

    if key_map:
        cross_verify_keys(db_files, salt_to_dbs, key_map, print)
        return save_results(db_files, salt_to_dbs, key_map, output_path, print)

    # 3. 微信 4.1.9+：内存无明文密钥，启用 LLDB 断点捕获 CCKeyDerivationPBKDF
    print("\n[*] 内存中未找到明文密钥（微信 4.1.9+ 正常现象），切换到 LLDB 断点捕获模式。")
    print("=" * 60)
    print("  请在微信中触发一次登录操作以捕获主密钥（只需一次）")
    print("=" * 60)
    print("  - 若当前已登录：微信设置 → 退出登录（不要退出微信）→ 重新扫码/确认登录")
    print("  - 若当前在登录界面：直接点击登录 / 手机确认登录即可")
    print(f"\n[*] 正在附加 LLDB 到微信进程 PID={pids[0]}（等待最多 {_DEFAULT_LLDB_TIMEOUT} 秒）...")

    ph_hex, prf_name, rounds = _capture_passphrase_lldb(pids[0], timeout=_DEFAULT_LLDB_TIMEOUT)
    print(f"[+] 成功捕获 passphrase ({ph_hex[:8]}..., prf={prf_name}, rounds={rounds})")

    key_map = _derive_keys_from_passphrase(
        bytes.fromhex(ph_hex), db_files, salt_to_dbs, prf_name=prf_name, rounds=rounds
    )
    if not key_map:
        raise RuntimeError(
            "已捕获 passphrase，但 PBKDF2 派生后未能验证任何数据库密钥。\n"
            "请确认选择的数据目录与当前登录的微信账号一致。"
        )

    _save_passphrase(passphrase_path, ph_hex, prf_name, rounds)
    print(f"[+] passphrase 已缓存到: {passphrase_path}")

    cross_verify_keys(db_files, salt_to_dbs, key_map, print)
    return save_results(db_files, salt_to_dbs, key_map, output_path, print)
