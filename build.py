#!/usr/bin/env python3
"""
Parallel Native ARM64 Build System for Orbi (Zero-VM, Zero-Rosetta Container Runtime)
Compiles:
  1. build/liborbi_jit.a  - Shared x86_64->arm64 MAP_JIT + VFS + Darwin epoll/eventfd + XNU Sandbox core
  2. bin/orbi-linux-x86_64 - Linux x86_64 ELF/Container Runtime (native arm64 Mach-O)
  3. bin/orbi-win64        - Windows x86_64 PE32+ Container Runtime (native arm64 Mach-O, if src/win64_runtime.c exists)
"""
import concurrent.futures
import glob
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
BLINK_ROOT = os.path.join(ROOT, "vendor", "blink")
BLINK_SRC_DIR = os.path.join(BLINK_ROOT, "blink")
OBJ_DIR = os.path.join(ROOT, "build", "obj")
BIN_DIR = os.path.join(ROOT, "bin")

COMMON_FLAGS = [
    "/usr/bin/clang",
    "-arch", "arm64",
    "-std=gnu11",
    "-O3",
    "-DNDEBUG",
    "-U_FORTIFY_SOURCE",
    "-fno-align-functions",
    "-fno-common",
    "-pthread",
    "-fpie",
    "-fomit-frame-pointer",
    "-Wno-deprecated-declarations",
    "-Wno-unused-function",
    "-D_FILE_OFFSET_BITS=64",
    "-D_DARWIN_C_SOURCE",
    "-D_DEFAULT_SOURCE",
    "-D_BSD_SOURCE",
    "-D_GNU_SOURCE",
    '-DBUILD_MODE="opt"',
    '-DBUILD_TOOLCHAIN="apple-clang-arm64"',
    '-DBLINK_COMMITS="1"',
    '-DBLINK_GITSHA="orbi"',
    '-DCONFIG_ARGUMENTS="--enable-vfs --xnu-sandbox --darwin-epoll"',
    '-DBLINK_UNAME_V="Orbi-NonVM-XNU"',
    f"-iquote{BLINK_ROOT}",
    "-include", os.path.join(BLINK_ROOT, "config.h"),
]

UOP_EXTRA = [
    "-fno-stack-protector",
    "-fno-sanitize=all",
    "-O2",
    "-fomit-frame-pointer",
]

def compile_one(src_path: str) -> str:
    base = os.path.basename(src_path)
    obj_path = os.path.join(OBJ_DIR, base[:-2] + ".o")
    hdrs = glob.glob(os.path.join(BLINK_SRC_DIR, "*.h")) + glob.glob(os.path.join(ROOT, "src", "*.h"))
    latest_hdr = max((os.path.getmtime(h) for h in hdrs), default=0)
    if os.path.exists(obj_path) and os.path.getmtime(obj_path) >= max(os.path.getmtime(src_path), latest_hdr):
        return obj_path
    cmd = list(COMMON_FLAGS)
    if base in ("uop.c", "avxjit.c"):
        cmd.extend(UOP_EXTRA)
    cmd.extend(["-c", src_path, "-o", obj_path])
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Failed compiling {base}:\n{res.stderr}")
    return obj_path

def generate_win64_helpers_header():
    import struct
    helper_src = os.path.join(ROOT, "src", "win64_guest_helpers.c")
    helper_obj = os.path.join(ROOT, "build", "win64_guest_helpers.obj")
    header_out = os.path.join(ROOT, "build", "win64_guest_helpers.h")
    subprocess.run([
        "/usr/bin/clang", "-target", "x86_64-pc-windows-msvc",
        "-O2", "-fno-builtin", "-fno-stack-protector", "-mno-stack-arg-probe",
        "-c", helper_src, "-o", helper_obj
    ], check=True)

    data = open(helper_obj, "rb").read()
    machine, nsec, _, sym_off, nsyms, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, 0)
    sec_off = 20 + opt_sz
    text_bytes = b""
    text_sec_num = 1
    for i in range(nsec):
        name, vsz, rva, rawsz, rawptr = struct.unpack_from("<8sIIII", data, sec_off + i * 40)
        sname = name.rstrip(b"\x00").decode(errors="ignore")
        if sname == ".text":
            text_bytes = data[rawptr:rawptr + rawsz]
            text_sec_num = i + 1
            break

    # Parse COFF symbol table + string table
    strtab_off = sym_off + nsyms * 18
    sym_offsets = {}
    idx = 0
    while idx < nsyms:
        raw_name = data[sym_off + idx * 18 : sym_off + idx * 18 + 8]
        val, secnum, symtype, sclass, naux = struct.unpack_from("<IhHBB", data, sym_off + idx * 18 + 8)
        if raw_name[:4] == b"\x00\x00\x00\x00":
            soff = struct.unpack_from("<I", raw_name, 4)[0]
            end = data.find(b"\x00", strtab_off + soff)
            sname = data[strtab_off + soff : end].decode(errors="ignore")
        else:
            sname = raw_name.rstrip(b"\x00").decode(errors="ignore")
        if secnum == text_sec_num and sclass == 2 and sname.startswith("g_"):
            sym_offsets[sname] = val
        idx += 1 + naux

    name_map = {
        "_initterm": "g_initterm",
        "_initterm_e": "g_initterm_e",
        "qsort": "g_qsort",
        "memcpy": "g_memcpy",
        "memmove": "g_memmove",
        "memset": "g_memset",
        "memcmp": "g_memcmp",
        "memchr": "g_memchr",
        "strlen": "g_strlen",
        "wcslen": "g_wcslen",
        "strcmp": "g_strcmp",
        "strncmp": "g_strncmp",
        "_stricmp": "g_stricmp",
        "_strnicmp": "g_strnicmp",
        "strcpy": "g_strcpy",
        "strncpy": "g_strncpy",
        "strcat": "g_strcat",
        "strchr": "g_strchr",
        "strrchr": "g_strrchr",
        "strstr": "g_strstr",
        "strspn": "g_strspn",
        "strcspn": "g_strcspn",
        "strpbrk": "g_strpbrk",
        "isalpha": "g_isalpha",
        "isdigit": "g_isdigit",
        "isalnum": "g_isalnum",
        "iscntrl": "g_iscntrl",
        "isspace": "g_isspace",
        "ispunct": "g_ispunct",
        "isxdigit": "g_isxdigit",
        "tolower": "g_tolower",
        "toupper": "g_toupper",
        "atoi": "g_atoi",
        "_ultoa": "g_ultoa",
        "__intrinsic_setjmpex": "g_setjmpex",
        "_setjmp": "g_setjmpex",
        "longjmp": "g_longjmp",
    }

    lines = [
        "#ifndef WIN64_GUEST_HELPERS_H_",
        "#define WIN64_GUEST_HELPERS_H_",
        "#include <stdint.h>",
        "static const uint8_t kGuestHelperCode[] = {",
    ]
    hex_bytes = ", ".join(f"0x{b:02x}" for b in text_bytes)
    lines.append("  " + hex_bytes)
    lines.append("};")
    lines.append("struct GuestHelperSym { const char *name; uint32_t offset; };")
    lines.append("static const struct GuestHelperSym kGuestHelperSyms[] = {")
    for crt_name, g_name in sorted(name_map.items()):
        if g_name in sym_offsets:
            lines.append(f'  {{"{crt_name}", 0x{sym_offsets[g_name]:x}}},')
    lines.append("  {0, 0}")
    lines.append("};")
    lines.append("#endif")
    open(header_out, "w").write("\n".join(lines) + "\n")

def main():
    t0 = time.perf_counter()
    os.makedirs(OBJ_DIR, exist_ok=True)
    os.makedirs(BIN_DIR, exist_ok=True)

    all_c = sorted(glob.glob(os.path.join(BLINK_SRC_DIR, "*.c")))
    lib_srcs = [p for p in all_c if os.path.basename(p) not in ("blink.c", "blinkenlights.c")]
    rr_src = os.path.join(ROOT, "src", "orbi_rr.c")
    lib_srcs.append(rr_src)
    blink_main = os.path.join(BLINK_SRC_DIR, "blink.c")

    print(f"[build] Compiling {len(lib_srcs) + 1} native arm64 translation units across {os.cpu_count()} M4 cores...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=os.cpu_count() or 8) as pool:
        lib_objs = list(pool.map(compile_one, lib_srcs))
        main_obj = compile_one(blink_main)

    lib_archive = os.path.join(ROOT, "build", "liborbi_jit.a")
    if os.path.exists(lib_archive):
        os.remove(lib_archive)
    subprocess.run(["/usr/bin/ar", "rcs", lib_archive] + lib_objs, check=True)

    metal_src = os.path.join(ROOT, "src", "orbi_metal_bridge.m")
    metal_obj = os.path.join(OBJ_DIR, "orbi_metal_bridge.o")
    r_m = subprocess.run([
        "/usr/bin/clang", "-arch", "arm64", "-O3", "-fobjc-arc",
        "-c", metal_src, "-o", metal_obj
    ], capture_output=True, text=True)
    if r_m.returncode != 0:
        raise RuntimeError(f"Failed compiling orbi_metal_bridge.m:\n{r_m.stderr}")

    MTL_FRAMEWORKS = ["-framework", "Metal", "-framework", "MetalPerformanceShaders", "-framework", "Foundation"]
    linux_bin = os.path.join(BIN_DIR, "orbi-linux-x86_64")
    subprocess.run([
        "/usr/bin/clang", "-arch", "arm64", "-pthread", "-pie",
        main_obj, metal_obj, lib_archive, "-lz", "-lm", *MTL_FRAMEWORKS, "-o", linux_bin
    ], check=True)

    win_src = os.path.join(ROOT, "src", "win64_runtime.c")
    if os.path.exists(win_src):
        generate_win64_helpers_header()
        win_obj = os.path.join(OBJ_DIR, "win64_runtime.o")
        build_inc = os.path.join(ROOT, "build")
        res = subprocess.run(COMMON_FLAGS + [f"-I{build_inc}", "-c", win_src, "-o", win_obj],
                             capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Failed compiling win64_runtime.c:\n{res.stderr}")
        win_bin = os.path.join(BIN_DIR, "orbi-win64")
        subprocess.run([
            "/usr/bin/clang", "-arch", "arm64", "-pthread",
            win_obj, metal_obj, lib_archive, "-lz", "-lm", *MTL_FRAMEWORKS, "-o", win_bin
        ], check=True)
        print(f"[build] Linked {win_bin}")

    hvf_src = os.path.join(ROOT, "src", "hvf_arm64_runtime.c")
    hvf_ent = os.path.join(ROOT, "src", "hvf.entitlements")
    if os.path.exists(hvf_src):
        hvf_bin = os.path.join(BIN_DIR, "orbi-linux-arm64")
        rr_obj = os.path.join(OBJ_DIR, "orbi_rr.o")
        res = subprocess.run([
            "/usr/bin/clang", "-arch", "arm64", "-std=gnu11", "-O3",
            "-pthread", "-Wno-deprecated-declarations",
            hvf_src, metal_obj, rr_obj,
            "-framework", "Hypervisor", "-framework", "Metal",
            "-framework", "MetalPerformanceShaders", "-framework", "Foundation",
            "-o", hvf_bin
        ], capture_output=True, text=True)
        if res.returncode != 0:
            raise RuntimeError(f"Failed compiling hvf_arm64_runtime.c:\n{res.stderr}")
        subprocess.run([
            "/usr/bin/codesign", "-s", "-", "--entitlements", hvf_ent, "--force", hvf_bin
        ], check=True, stderr=subprocess.DEVNULL)
        print(f"[build] Linked & HVF-signed {hvf_bin} (+ Tri-Silicon Metal & MPSGraph/ANE)")

    # Build drop-in freestanding guest Linux arm64 + amd64 CUDA drivers (`libcuda.so.1`)
    import shutil as _sh
    cuda_src = os.path.join(ROOT, "src", "guest_libcuda.c")
    if os.path.exists(cuda_src) and _sh.which("zig"):
        for tgt, out_name in (("aarch64-linux-musl", "libcuda.so.1"),
                              ("x86_64-linux-musl", "libcuda-amd64.so.1")):
            cuda_so = os.path.join(ROOT, "build", out_name)
            subprocess.run([
                "zig", "cc", "-target", tgt, "-O2", "-nostdlib",
                "-shared", "-fPIC", cuda_src, "-o", cuda_so
            ], check=True)
            print(f"[build] Built guest CUDA->Metal/ANE driver {cuda_so} ({tgt})")

    i386_src = os.path.join(ROOT, "src", "linux_i386_runtime.c")
    if os.path.exists(i386_src):
        i386_obj = os.path.join(OBJ_DIR, "linux_i386_runtime.o")
        r32 = subprocess.run(COMMON_FLAGS + ["-c", i386_src, "-o", i386_obj],
                             capture_output=True, text=True)
        if r32.returncode != 0:
            raise RuntimeError(f"Failed compiling linux_i386_runtime.c:\n{r32.stderr}")
        i386_bin = os.path.join(BIN_DIR, "orbi-linux-i386")
        subprocess.run([
            "/usr/bin/clang", "-arch", "arm64", "-pthread",
            i386_obj, metal_obj, lib_archive, "-lz", "-lm", *MTL_FRAMEWORKS, "-o", i386_bin
        ], check=True)
        print(f"[build] Linked {i386_bin}")

    win_arm64_src = os.path.join(ROOT, "src", "win_arm64_runtime.c")
    if os.path.exists(win_arm64_src):
        win_arm64_bin = os.path.join(BIN_DIR, "orbi-win-arm64")
        rwa = subprocess.run([
            "/usr/bin/clang", "-arch", "arm64", "-std=gnu11", "-O3",
            "-pthread", "-Wno-deprecated-declarations",
            win_arm64_src, "-framework", "Hypervisor", "-o", win_arm64_bin
        ], capture_output=True, text=True)
        if rwa.returncode != 0:
            raise RuntimeError(f"Failed compiling win_arm64_runtime.c:\n{rwa.stderr}")
        subprocess.run([
            "/usr/bin/codesign", "-s", "-", "--entitlements", hvf_ent, "--force", win_arm64_bin
        ], check=True, stderr=subprocess.DEVNULL)
        print(f"[build] Linked & HVF-signed {win_arm64_bin}")

    win32_src = os.path.join(ROOT, "src", "win32_runtime.c")
    if os.path.exists(win32_src):
        w32_obj = os.path.join(OBJ_DIR, "win32_runtime.o")
        rw32 = subprocess.run(COMMON_FLAGS + ["-c", win32_src, "-o", w32_obj],
                              capture_output=True, text=True)
        if rw32.returncode != 0:
            raise RuntimeError(f"Failed compiling win32_runtime.c:\n{rw32.stderr}")
        win32_bin = os.path.join(BIN_DIR, "orbi-win32")
        subprocess.run([
            "/usr/bin/clang", "-arch", "arm64", "-pthread",
            w32_obj, metal_obj, lib_archive, "-lz", "-lm", *MTL_FRAMEWORKS, "-o", win32_bin
        ], check=True)
        print(f"[build] Linked {win32_bin}")

    # Native sub-millisecond Mach-O CLI launcher (`bin/orbital` + `bin/orbi` alias)
    cli_src = os.path.join(ROOT, "src", "orbi_cli.c")
    if os.path.exists(cli_src):
        orbital_bin = os.path.join(BIN_DIR, "orbital")
        orbi_bin = os.path.join(BIN_DIR, "orbi")
        rcli = subprocess.run([
            "/usr/bin/clang", "-arch", "arm64", "-std=gnu11", "-O3",
            cli_src, "-o", orbital_bin
        ], capture_output=True, text=True)
        if rcli.returncode != 0:
            raise RuntimeError(f"Failed compiling orbi_cli.c:\n{rcli.stderr}")
        import shutil as _sh2
        _sh2.copy2(orbital_bin, orbi_bin)
        print(f"[build] Linked native Mach-O launcher {orbital_bin} (+ {orbi_bin})")

    # Ship Blink ISC license notice alongside compiled binaries (ISC license requirement)
    import shutil
    blink_lic = os.path.join(BLINK_ROOT, "LICENSE")
    if os.path.exists(blink_lic):
        shutil.copy2(blink_lic, os.path.join(BIN_DIR, "LICENSE.blink"))

    dt = time.perf_counter() - t0
    print(f"[build] Built {linux_bin} in {dt:.2f}s")

if __name__ == "__main__":
    main()
