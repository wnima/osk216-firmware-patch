import argparse
import struct
import sys
from pathlib import Path

APP_BASE = 0x002000
SFC_END = 0x068700
CHIPKEY = 0x3496
XIP_BASE = 0x01E00120


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def read_jlfs_entry(jl_crc16, nulltermstr, buf, off, base_off, after_hdr=False):
    hcrc, hdr = struct.unpack_from('<H30s', buf, off)
    hcrc_ok = (jl_crc16(hdr) == hcrc)
    edcrc, eoff, esize, eflags, eresvd, eindex, ename = struct.unpack('<HIIBBH16s', hdr)
    name = nulltermstr(ename, 'ascii')
    if after_hdr:
        doff = off + 32
        dsize = off + esize - doff
    else:
        doff = base_off + eoff
        dsize = esize
    return {
        'hdr_off': off,
        'hcrc_ok': hcrc_ok,
        'data_crc': edcrc,
        'offset': eoff,
        'size': esize,
        'flags': eflags,
        'resvd': eresvd,
        'index': eindex,
        'name': name,
        'data_offset': doff,
        'data_size': dsize,
    }


def decode_range(pi32v2isa, table, fw, app_doff, va_start, va_end):
    va = va_start
    while va < va_end:
        foff = app_doff + (va - XIP_BASE)
        if va == 0x1e39556:
            tbl = bytes(fw[foff:foff + 6])
            print(f'  0x{va:08x}: {tbl.hex(" "):18s} ; tbb table [0..4]={list(tbl[:5])}, pad={tbl[5]}')
            va += 6
            continue
        if va == 0x1e3a58c:
            dead = bytes(fw[foff:foff + (0x1e3a5a0 - 0x1e3a58c)])
            print(f'  0x{va:08x}: {dead.hex(" "):18s} ; (skipped by goto -> 0x1e3a5a0)')
            va = 0x1e3a5a0
            continue
        chunk = bytes(fw[foff:foff + 8])
        insn, fields, n = pi32v2isa.decode(table, chunk, 0)
        text = pi32v2isa.format(insn, fields)
        raw_bytes = bytes(fw[foff:foff + n]).hex(' ')
        print(f'  0x{va:08x}: {raw_bytes:18s} {text}')
        va += n


def verify_all_jlfs(jl_crc16, jl_enc_cipher, jl_sfc_cipher, nulltermstr, raw_img):
    fw = bytearray(raw_img)
    off = 0x1020
    app_base = None
    while True:
        jl_enc_cipher(fw, off, 32, 0xFFFF)
        ent = read_jlfs_entry(jl_crc16, nulltermstr, fw, off, 0x1000, after_hdr=False)
        assert ent['hcrc_ok'], f'Top JLFS header CRC mismatch @0x{off:X}'
        if ent['name'] == 'uboot.boot':
            ub_base = ent['data_offset']
            bcount = 1
            idx = 0
            while idx < bcount:
                hoff = ub_base + idx * 16
                jl_enc_cipher(fw, hoff, 16, 0xFFFF)
                bhdr, bhcrc = struct.unpack_from('<14sH', fw, hoff)
                assert jl_crc16(bhdr) == bhcrc, f'uboot bank {idx} hdr CRC mismatch'
                bid, bsz, _bload, boff, _bcrc = struct.unpack('<HHIIH', bhdr)
                if idx == 0:
                    bcount = bid
                jl_enc_cipher(fw, ub_base + boff, bsz, 0xFFFF)
                idx += 1
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            assert jl_crc16(blob) == ent['data_crc'], 'uboot.boot data CRC mismatch'
        elif ent['name'] == 'isd_config.ini':
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            assert jl_crc16(blob) == ent['data_crc'], 'isd_config.ini data CRC mismatch'
        elif ent['flags'] == 0x81 and ent['name'] == 'app_dir_head':
            app_base = ent['data_offset']
        elif not (ent['flags'] & 0x10):
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            assert jl_crc16(blob) == ent['data_crc'], f'{ent["name"]} data CRC mismatch'
        if ent['index'] != 0:
            break
        off += 32

    assert app_base == APP_BASE
    jl_sfc_cipher(fw, APP_BASE, SFC_END - APP_BASE, APP_BASE, CHIPKEY)
    cur = APP_BASE
    results = [('top', 'uboot.boot'), ('top', 'isd_config.ini')]
    while True:
        ent = read_jlfs_entry(jl_crc16, nulltermstr, fw, cur, APP_BASE, after_hdr=True)
        assert ent['hcrc_ok'], f'SFC JLFS header CRC mismatch @0x{cur:X}'
        if ent['name'] == 'app_area_head':
            area_blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            assert jl_crc16(area_blob) == ent['data_crc'], 'app_area_head data CRC mismatch'
            results.append(('sfc', 'app_area_head'))
            sub = ent['hdr_off'] + 32
            while True:
                aent = read_jlfs_entry(jl_crc16, nulltermstr, fw, sub, ent['hdr_off'], after_hdr=False)
                assert aent['hcrc_ok'], f'App sub-entry header CRC mismatch @0x{sub:X}'
                if not (aent['flags'] & 0x10):
                    blob = bytes(fw[aent['data_offset']:aent['data_offset'] + aent['data_size']])
                    assert jl_crc16(blob) == aent['data_crc'], f'{aent["name"]} data CRC mismatch'
                    results.append(('app', aent['name']))
                if aent['index'] != 0:
                    break
                sub += 32
        elif ent['flags'] == 0x83:
            dir_blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            assert jl_crc16(dir_blob) == ent['data_crc'], f'{ent["name"]}/ data CRC mismatch'
            results.append(('sfc', f'{ent["name"]}/'))
            sub = ent['hdr_off'] + 32
            while True:
                tent = read_jlfs_entry(jl_crc16, nulltermstr, fw, sub, ent['hdr_off'], after_hdr=False)
                assert tent['hcrc_ok'], f'Dir {ent["name"]} sub-entry header CRC mismatch @0x{sub:X}'
                blob = bytes(fw[tent['data_offset']:tent['data_offset'] + tent['data_size']])
                assert jl_crc16(blob) == tent['data_crc'], f'{ent["name"]}/{tent["name"]} data CRC mismatch'
                results.append((f'dir:{ent["name"]}', tent['name']))
                if tent['index'] != 0:
                    break
                sub += 32
        else:
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            assert jl_crc16(blob) == ent['data_crc'], f'{ent["name"]} data CRC mismatch'
            results.append(('sfc', ent['name']))
        if ent['index'] != 0:
            break
        cur += ent['size']
    return results


def main() -> None:
    root = repo_root()
    ap = argparse.ArgumentParser(description='Apply verified volume & UAC fixes to an OSK216 BR25 flash dump.')
    ap.add_argument(
        '--in',
        dest='in_path',
        type=Path,
        default=root / 'work' / 'osk216_br25_flash.bin',
        help='Original untouched 512 KiB flash dump (default: work/osk216_br25_flash.bin)',
    )
    ap.add_argument(
        '--out',
        dest='out_path',
        type=Path,
        default=root / 'work' / 'osk216_br25_flash_patched.bin',
        help='Output patched 512 KiB flash image (default: work/osk216_br25_flash_patched.bin)',
    )
    ap.add_argument(
        '--tools-dir',
        type=Path,
        default=root / 'third_party',
        help='Directory containing jl-misctools and pi32v2-isa (default: third_party/)',
    )
    args = ap.parse_args()

    misctools_fw = args.tools_dir / 'jl-misctools' / 'firmware'
    isa_repo = args.tools_dir / 'pi32v2-isa'
    if not misctools_fw.exists():
        raise FileNotFoundError(f'jl-misctools not found at {misctools_fw}. Run scripts/setup_deps.ps1 first.')
    if not isa_repo.exists():
        raise FileNotFoundError(f'pi32v2-isa not found at {isa_repo}. Run scripts/setup_deps.ps1 first.')

    sys.path.insert(0, str(misctools_fw))
    sys.path.insert(0, str(isa_repo))

    import pi32v2isa
    from jltech.crc import jl_crc16
    from jltech.cipher import jl_enc_cipher, jl_sfc_cipher
    from jltech.utils import nulltermstr

    raw = args.in_path.read_bytes()
    assert len(raw) == 524288, f'Expected 512 KiB image, got {len(raw)} bytes'

    fw = bytearray(raw)
    jl_sfc_cipher(fw, APP_BASE, SFC_END - APP_BASE, APP_BASE, CHIPKEY)

    area_ent = read_jlfs_entry(jl_crc16, nulltermstr, fw, APP_BASE, APP_BASE, after_hdr=True)
    assert area_ent['hcrc_ok'] and area_ent['name'] == 'app_area_head'
    orig_area_blob = bytes(fw[area_ent['data_offset']:area_ent['data_offset'] + area_ent['data_size']])
    assert jl_crc16(orig_area_blob) == area_ent['data_crc'], 'Original app_area_head CRC mismatch'

    app_ent = None
    sub = APP_BASE + 32
    while True:
        aent = read_jlfs_entry(jl_crc16, nulltermstr, fw, sub, APP_BASE, after_hdr=False)
        assert aent['hcrc_ok'], f'Sub-entry header CRC mismatch @0x{sub:X}'
        if aent['name'] == 'app.bin':
            app_ent = aent
            break
        if aent['index'] != 0:
            break
        sub += 32

    assert app_ent is not None, 'app.bin entry not found'
    app_hdr_off = app_ent['hdr_off']
    app_doff = app_ent['data_offset']
    app_dsize = app_ent['data_size']
    print(f'Located app.bin: hdr=0x{app_hdr_off:06X}, data=0x{app_doff:06X}, size={app_dsize}')
    assert app_doff == 0x2120 and app_dsize == 388438
    assert jl_crc16(fw[app_doff:app_doff + app_dsize]) == app_ent['data_crc'], 'Original app.bin CRC mismatch'

    patches = [
        (
            'Patch 1A: app_audio_set_volume tbb[3] WTONE->MUSIC',
            0x1e39559,
            bytes.fromhex('1a'),
            bytes.fromhex('03'),
        ),
        (
            'Patch 1B: app_audio_get_volume WTONE reads knob b[0x15f94]',
            0x1e39658,
            bytes.fromhex('42 e0 ea 03 40 2f d8 ee 11 02'),
            bytes.fromhex('c0 ff 94 5f 01 00 54 ee 00 00'),
        ),
        (
            'Patch 1C: tone switch max_vol[WTONE] 15->30',
            0x1e42cc2,
            bytes.fromhex('41 2f'),
            bytes.fromhex('41 3e'),
        ),
        (
            'Patch 2A: UAC Speaker Feature Unit ID=2 Mute-only (01 00 00)',
            0x1e49d58,
            bytes.fromhex('0a 24 06 02 01 01 01 02 02 00'),
            bytes.fromhex('0a 24 06 02 01 01 01 00 00 00'),
        ),
        (
            'Patch 2B: uac_init CUR_L/R/DEF = 0xFF0F (100% -> dig vol 31/31 = 0 dB)',
            0x1e3a584,
            bytes.fromhex('40 21 bf ea 4a f8 e0 e1'),
            bytes.fromhex('c0 ff 0f ff 00 00 04 8a'),
        ),
        (
            'Patch 2C: USB Device Descriptor bcdDevice 0x0100 -> 0x0101',
            0x1e49ec0,
            bytes.fromhex('00 01'),
            bytes.fromhex('01 01'),
        ),
    ]

    for label, va, exp, rep in patches:
        foff = app_doff + (va - XIP_BASE)
        assert len(exp) == len(rep), f'Length mismatch for {label}'
        actual = bytes(fw[foff:foff + len(exp)])
        assert actual == exp, (
            f'{label} orig mismatch @0x{va:08x} (flash 0x{foff:06x}): got {actual.hex(" ")}, expected {exp.hex(" ")}'
        )
        fw[foff:foff + len(rep)] = rep
        print(f'Applied {label} @ vaddr 0x{va:08x} (flash 0x{foff:06x}): {exp.hex(" ")} -> {rep.hex(" ")}')

    new_app_dcrc = jl_crc16(fw[app_doff:app_doff + app_dsize])
    struct.pack_into('<H', fw, app_hdr_off + 2, new_app_dcrc)
    new_app_hcrc = jl_crc16(fw[app_hdr_off + 2:app_hdr_off + 32])
    struct.pack_into('<H', fw, app_hdr_off, new_app_hcrc)
    print(f'Updated app.bin CRC @0x{app_hdr_off:06X}: data_crc=0x{new_app_dcrc:04X}, head_crc=0x{new_app_hcrc:04X}')

    new_area_dcrc = jl_crc16(fw[APP_BASE + 32:APP_BASE + area_ent['size']])
    struct.pack_into('<H', fw, APP_BASE + 2, new_area_dcrc)
    new_area_hcrc = jl_crc16(fw[APP_BASE + 2:APP_BASE + 32])
    struct.pack_into('<H', fw, APP_BASE, new_area_hcrc)
    print(f'Updated app_area_head CRC @0x{APP_BASE:06X}: data_crc=0x{new_area_dcrc:04X}, head_crc=0x{new_area_hcrc:04X}')

    table = pi32v2isa.load()
    print('\n=== Decoded patched regions ===')
    for va_s, va_e in [
        (0x1e3954e, 0x1e39562),
        (0x1e39652, 0x1e39666),
        (0x1e3a580, 0x1e3a5a8),
        (0x1e42cbc, 0x1e42ccc),
    ]:
        print(f'[{va_s:#010x}..{va_e:#010x}]')
        decode_range(pi32v2isa, table, fw, app_doff, va_s, va_e)
    fu_off = app_doff + (0x1e49d58 - XIP_BASE)
    print(f'[0x1e49d58 Feature Unit ID=2] {bytes(fw[fu_off:fu_off + 10]).hex(" ")}')
    dd_off = app_doff + (0x1e49eb4 - XIP_BASE)
    print(f'[0x1e49eb4..0x1e49ec6 Device Descriptor] {bytes(fw[dd_off:dd_off + 18]).hex(" ")}')

    jl_sfc_cipher(fw, APP_BASE, SFC_END - APP_BASE, APP_BASE, CHIPKEY)
    args.out_path.parent.mkdir(parents=True, exist_ok=True)
    args.out_path.write_bytes(fw)
    print(f'\nWrote {args.out_path} ({len(fw)} bytes)')

    patched = args.out_path.read_bytes()
    assert len(patched) == 524288
    assert patched[0x000000:0x002000] == raw[0x000000:0x002000], 'Boot/header region modified unexpectedly!'
    assert patched[0x060E76:0x080000] == raw[0x060E76:0x080000], 'cfg_tool/tone/VM/BTIF/key_mac region modified!'

    verified = verify_all_jlfs(jl_crc16, jl_enc_cipher, jl_sfc_cipher, nulltermstr, patched)
    print(f'Full JLFS CRC verification PASSED ({len(verified)} entries checked):')
    print('  ' + ', '.join(f'{s}:{n}' for s, n in verified))

    diff_sectors = [s for s in range(0, len(raw), 4096) if patched[s:s + 4096] != raw[s:s + 4096]]
    print('Differing 4 KiB sectors vs original:', [f'0x{s:06X}' for s in diff_sectors])


if __name__ == '__main__':
    main()
