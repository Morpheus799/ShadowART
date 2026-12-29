#!/usr/bin/env python3
"""Package module/ sources + compiled .ko binaries into a KMI-specific KernelSU module ZIP."""
import argparse, pathlib, re, shutil, stat, struct, subprocess, zipfile
from sync_version import read_version, sync_all

ROOT = pathlib.Path(__file__).resolve().parent.parent
MOD_DIR = ROOT / "module"

SOURCE_FILES = [
    "module.prop",
    "customize.sh",
    "post-fs-data.sh",
    "post-mount.sh",
    "service.sh",
    "uninstall.sh",
    "shadowart-ctl.sh",
    "webroot/index.html",
    "webroot/style.css",
    "webroot/app.js",
]

KO_NAMES = [
    "shadowart_4k.ko",
    "shadowart_16k.ko",
]

KMI_SPECS = {
    "android15-6.6": {
        "kernel_series": "6.6",
        "init_off": 0x188,
        "cleanup_off": 0x5B8,
        "require_ext_modversions": False,
    },
    "android16-6.12": {
        "kernel_series": "6.12",
        "init_off": 0x188,
        "cleanup_off": 0x5F8,
        "require_ext_modversions": True,
    },
}


def verify_ko(path: pathlib.Path, kmi: str) -> None:
    spec = KMI_SPECS[kmi]
    data = path.read_bytes()
    assert data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, f"Bad ELF: {path}"
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    assert e_type == 1 and e_machine == 0xB7, f"Not AArch64 ET_REL: {path}"
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr = data[secs[e_shstrndx][4]:secs[e_shstrndx][4] + secs[e_shstrndx][5]]
    gstr = lambda tbl, idx: tbl[idx:tbl.find(b"\0", idx)].decode("utf-8", "replace")
    sec_by_name = {gstr(shstr, sh[0]): sh for sh in secs}

    for forbidden in (".BTF", ".BTF.base"):
        assert forbidden not in sec_by_name, f"{path.name} contains {forbidden}"

    assert "__versions" in sec_by_name and (sec_by_name["__versions"][2] & 0x2), (
        f"{path.name} missing SHF_ALLOC __versions section (CONFIG_MODVERSIONS)"
    )
    if spec["require_ext_modversions"]:
        for sec_name in ("__version_ext_crcs", "__version_ext_names"):
            assert sec_name in sec_by_name and (sec_by_name[sec_name][2] & 0x2), (
                f"{path.name} missing SHF_ALLOC {sec_name} section (CONFIG_EXTENDED_MODVERSIONS)"
            )

    assert ".modinfo" in sec_by_name, f"{path.name} missing .modinfo section"
    mi_sh = sec_by_name[".modinfo"]
    modinfo_entries = [
        e.decode("utf-8", "replace")
        for e in data[mi_sh[4]:mi_sh[4] + mi_sh[5]].split(b"\0")
        if e
    ]
    vermagic = next((e[len("vermagic="):] for e in modinfo_entries if e.startswith("vermagic=")), "")
    expected_prefix = f"{spec['kernel_series']}."
    assert vermagic.startswith(expected_prefix), (
        f"{path.name} vermagic mismatch for {kmi}: got {vermagic!r}, expected prefix {expected_prefix!r}"
    )

    symtab = next(sh for sh in secs if sh[1] == 2)
    strtab = data[secs[symtab[6]][4]:secs[symtab[6]][4] + secs[symtab[6]][5]]
    relocs = {}
    for sh in secs:
        if gstr(shstr, sh[0]) == ".rela.gnu.linkonce.this_module":
            for j in range(sh[5] // sh[9]):
                r_off, r_info, _ = struct.unpack_from("<QQq", data, sh[4] + j * sh[9])
                st_name = struct.unpack_from("<I", data, symtab[4] + (r_info >> 32) * symtab[9])[0]
                relocs[gstr(strtab, st_name)] = r_off
    assert relocs.get("init_module") == spec["init_off"] and relocs.get("cleanup_module") == spec["cleanup_off"], (
        f"{path.name} ({kmi}) bad struct module relocs: {relocs}, "
        f"expected init={hex(spec['init_off'])} cleanup={hex(spec['cleanup_off'])}"
    )


def render_zip_module_prop(raw: bytes, kmi: str) -> bytes:
    txt = raw.decode("utf-8")
    out = re.sub(
        r"(?m)^(description=.*)$",
        rf"\1 ({kmi})",
        txt,
        count=1,
    )
    return out.encode("utf-8")


def render_kernel_conf(kmi: str) -> bytes:
    series = KMI_SPECS[kmi]["kernel_series"]
    return f"TARGET_KMI={kmi}\nTARGET_KERNEL_SERIES={series}\n".encode("utf-8")


def main() -> None:
    ap = argparse.ArgumentParser(description="Package ShadowART KernelSU module ZIP")
    ap.add_argument("--kmi", choices=sorted(KMI_SPECS.keys()), default="android15-6.6",
                    help="Target GKI KMI version (default: android15-6.6)")
    ap.add_argument("--ko-dir", type=pathlib.Path, default=ROOT / "build",
                    help="Directory containing compiled shadowart_4k.ko and shadowart_16k.ko (default: build/)")
    ap.add_argument("--out-dir", type=pathlib.Path, default=ROOT / "dist",
                    help="Output directory for generated ZIP (default: dist/)")
    args = ap.parse_args()

    # Sync VERSION into module.prop & webroot/index.html before packaging
    sync_all(write=True)
    ver_name, _ver_code = read_version()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    out_zip = args.out_dir / f"ShadowART-{ver_name}-{args.kmi}.zip"

    for rel in SOURCE_FILES:
        p = MOD_DIR / rel
        assert p.is_file(), f"Missing source file: {p}"
        if p.suffix in {".sh", ".prop", ".js", ".html", ".css"}:
            raw = p.read_bytes()
            if b"\r\n" in raw:
                p.write_bytes(raw.replace(b"\r\n", b"\n"))

    ko_paths = []
    for name in KO_NAMES:
        kp = args.ko_dir / name
        assert kp.is_file(), f"Missing compiled module: {kp} (compile kernel/ first or pass --ko-dir)"
        verify_ko(kp, args.kmi)
        ko_paths.append((f"bin/{name}", kp))

    node = shutil.which("node")
    if node:
        subprocess.run([node, "--check", str(MOD_DIR / "webroot/app.js")], check=True)
    sh_bin = shutil.which("sh") or shutil.which("bash")
    if sh_bin and "system32" not in sh_bin.lower():
        for rel in SOURCE_FILES:
            if rel.endswith(".sh"):
                subprocess.run([sh_bin, "-n", str(MOD_DIR / rel)], check=True)

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in SOURCE_FILES:
            p = MOD_DIR / rel
            zi = zipfile.ZipInfo(rel)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            mode = 0o755 if rel.endswith(".sh") else 0o644
            zi.external_attr = ((stat.S_IFREG | mode) << 16)
            content = p.read_bytes()
            if rel == "module.prop":
                content = render_zip_module_prop(content, args.kmi)
            zf.writestr(zi, content)

        zi_kc = zipfile.ZipInfo("kernel.conf")
        zi_kc.compress_type = zipfile.ZIP_DEFLATED
        zi_kc.create_system = 3
        zi_kc.external_attr = ((stat.S_IFREG | 0o644) << 16)
        zf.writestr(zi_kc, render_kernel_conf(args.kmi))

        for arcname, kp in ko_paths:
            zi = zipfile.ZipInfo(arcname)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3
            zi.external_attr = ((stat.S_IFREG | 0o644) << 16)
            zf.writestr(zi, kp.read_bytes())

    with zipfile.ZipFile(out_zip, "r") as zf:
        assert zf.testzip() is None
    print(f"Packaged {out_zip} ({out_zip.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
