import argparse
import shutil
import struct
import sys
from pathlib import Path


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


def main() -> None:
    root = repo_root()
    ap = argparse.ArgumentParser(description='Decrypt and unpack OSK216 BR25 SPI flash dump.')
    ap.add_argument(
        '--flash',
        type=Path,
        default=root / 'work' / 'osk216_br25_flash.bin',
        help='Input 512 KiB flash dump (default: work/osk216_br25_flash.bin)',
    )
    ap.add_argument(
        '--out-dir',
        type=Path,
        default=root / 'work' / 'unpacked',
        help='Output directory (default: work/unpacked)',
    )
    ap.add_argument(
        '--tools-dir',
        type=Path,
        default=root / 'third_party',
        help='Directory containing jl-misctools (default: third_party/)',
    )
    args = ap.parse_args()

    misctools_fw = args.tools_dir / 'jl-misctools' / 'firmware'
    if not misctools_fw.exists():
        raise FileNotFoundError(f'jl-misctools not found at {misctools_fw}. Run scripts/setup_deps.ps1 first.')
    sys.path.insert(0, str(misctools_fw))

    from jltech.crc import jl_crc16
    from jltech.cipher import jl_enc_cipher, jl_sfc_cipher
    from jltech.chipkeybin import chipkeybin_decode
    from jltech.utils import nulltermstr

    raw = args.flash.read_bytes()
    fw = bytearray(raw)

    outdir = args.out_dir
    if outdir.exists():
        shutil.rmtree(outdir)
    outdir.mkdir(parents=True)
    tones_dir = outdir / 'tones'
    tones_dir.mkdir()

    (outdir / 'header_0x1000.bin').write_bytes(raw[0x1000:0x2000])

    header = bytearray(raw[0x1000:0x1020])
    jl_enc_cipher(header, 0, 32, 0xFFFF)
    header = header[:4] + raw[0x1004:0x1008] + header[8:16] + raw[0x1010:0x1020]
    _fhcrc, _fburnersz, fvid, fflashsz, ffsver, _fblockalign, _fresvd, _fspecopt, fpid = struct.unpack('<HH4sIBBBB16s', header)
    pid_str = fpid.split(b'\x00', 1)[0].rstrip(b'\xff').decode('ascii', errors='replace')
    print(f'Flash Header @0x1000: VID={fvid!r}, PID={pid_str!r}, FSver={ffsver}, FlashSize=0x{fflashsz:06X}')

    records = []
    chipkey = None
    app_base = None
    vm_off = None
    off = 0x1020
    while True:
        jl_enc_cipher(fw, off, 32, 0xFFFF)
        ent = read_jlfs_entry(jl_crc16, nulltermstr, fw, off, 0x1000, after_hdr=False)
        if not ent['hcrc_ok']:
            raise ValueError(f'Top JLFS header CRC mismatch @0x{off:X}')

        if ent['name'] == 'uboot.boot':
            ub_base = ent['data_offset']
            bcount = 1
            idx = 0
            while idx < bcount:
                hoff = ub_base + idx * 16
                jl_enc_cipher(fw, hoff, 16, 0xFFFF)
                bhdr, bhcrc = struct.unpack_from('<14sH', fw, hoff)
                if jl_crc16(bhdr) != bhcrc:
                    raise ValueError(f'uboot bank {idx} hdr CRC mismatch')
                bid, bsz, _bload, boff, _bcrc = struct.unpack('<HHIIH', bhdr)
                if idx == 0:
                    bcount = bid
                jl_enc_cipher(fw, ub_base + boff, bsz, 0xFFFF)
                idx += 1
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            crc_ok = (jl_crc16(blob) == ent['data_crc'])
            (outdir / 'uboot.boot').write_bytes(blob)
            records.append(('top', ent, 'ENC(0xFFFF)+bankcb', crc_ok, 'uboot.boot'))
        elif ent['name'] == 'isd_config.ini':
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            crc_ok = (jl_crc16(blob) == ent['data_crc'])
            (outdir / 'isd_config.ini').write_bytes(blob)
            ckdata, ckcrc = struct.unpack_from('<32sH', blob, 0)
            if jl_crc16(ckdata) == ckcrc:
                chipkey = chipkeybin_decode(ckdata)
            records.append(('top', ent, 'Plaintext', crc_ok, 'isd_config.ini'))
        elif ent['flags'] == 0x81 and ent['name'] == 'app_dir_head':
            app_base = ent['data_offset']
            records.append(('top', ent, 'DirPtr', None, f'(dir_ptr -> 0x{app_base:X})'))
        elif ent['flags'] & 0x10:
            abs_off = ent['offset']
            blob = raw[abs_off:abs_off + ent['size']]
            out_name = f"{ent['name']}.bin"
            (outdir / out_name).write_bytes(blob)
            ent_rec = dict(ent)
            ent_rec['data_offset'] = abs_off
            records.append(('top-rsv', ent_rec, 'RawFlash', None, out_name))
        else:
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            crc_ok = (jl_crc16(blob) == ent['data_crc'])
            (outdir / ent['name']).write_bytes(blob)
            records.append(('top', ent, 'Plaintext', crc_ok, ent['name']))

        if ent['index'] != 0:
            break
        off += 32

    assert chipkey is not None and app_base is not None
    print(f'Chipkey from isd_config.ini: 0x{chipkey:04X}, app_base: 0x{app_base:X}')

    # Scan VM reserved offset first from app_area_head directory if needed (fallback 0x68700)
    sfc_end = 0x68700
    jl_sfc_cipher(fw, app_base, sfc_end - app_base, app_base, chipkey)
    (outdir / f'sfc_decrypted_0x{app_base:x}.bin').write_bytes(fw[app_base:sfc_end])

    cur = app_base
    while True:
        ent = read_jlfs_entry(jl_crc16, nulltermstr, fw, cur, app_base, after_hdr=True)
        if not ent['hcrc_ok']:
            raise ValueError(f'SFC JLFS header CRC mismatch @0x{cur:X}')

        if ent['name'] == 'app_area_head':
            area_blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            area_crc_ok = (jl_crc16(area_blob) == ent['data_crc'])
            records.append(('sfc', ent, f'SFC(0x{chipkey:04X})', area_crc_ok, f'(app_area_head, entry=0x{ent["offset"]:X})'))

            sub = ent['hdr_off'] + 32
            while True:
                aent = read_jlfs_entry(jl_crc16, nulltermstr, fw, sub, ent['hdr_off'], after_hdr=False)
                if not aent['hcrc_ok']:
                    raise ValueError(f'App sub-entry header CRC mismatch @0x{sub:X}')
                if aent['flags'] & 0x10:
                    abs_off = aent['offset']
                    if aent['name'] == 'VM':
                        vm_off = abs_off
                    if aent['name'] in ('VM', 'BTIF'):
                        blob = raw[abs_off:abs_off + aent['size']]
                        fname = f"{aent['name']}.bin"
                        (outdir / fname).write_bytes(blob)
                        aent_rec = dict(aent)
                        aent_rec['data_offset'] = abs_off
                        records.append(('app-rsv', aent_rec, 'RawFlash', None, fname))
                    else:
                        aent_rec = dict(aent)
                        aent_rec['data_offset'] = abs_off
                        records.append(('app-rsv', aent_rec, 'ProtectDesc', None, f'({aent["name"]} descriptor)'))
                else:
                    blob = bytes(fw[aent['data_offset']:aent['data_offset'] + aent['data_size']])
                    crc_ok = (jl_crc16(blob) == aent['data_crc'])
                    (outdir / aent['name']).write_bytes(blob)
                    records.append(('app', aent, f'SFC(0x{chipkey:04X})', crc_ok, aent['name']))

                if aent['index'] != 0:
                    break
                sub += 32

        elif ent['flags'] == 0x83:
            dir_blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            dir_crc_ok = (jl_crc16(dir_blob) == ent['data_crc'])
            records.append(('sfc', ent, f'SFC(0x{chipkey:04X})', dir_crc_ok, f'{ent["name"]}/'))

            sub = ent['hdr_off'] + 32
            while True:
                tent = read_jlfs_entry(jl_crc16, nulltermstr, fw, sub, ent['hdr_off'], after_hdr=False)
                if not tent['hcrc_ok']:
                    raise ValueError(f'Dir {ent["name"]} sub-entry header CRC mismatch @0x{sub:X}')
                blob = bytes(fw[tent['data_offset']:tent['data_offset'] + tent['data_size']])
                crc_ok = (jl_crc16(blob) == tent['data_crc'])
                (tones_dir / tent['name']).write_bytes(blob)
                records.append((f'dir:{ent["name"]}', tent, f'SFC(0x{chipkey:04X})', crc_ok, f'tones/{tent["name"]}'))
                if tent['index'] != 0:
                    break
                sub += 32

        else:
            blob = bytes(fw[ent['data_offset']:ent['data_offset'] + ent['data_size']])
            crc_ok = (jl_crc16(blob) == ent['data_crc'])
            (outdir / ent['name']).write_bytes(blob)
            records.append(('sfc', ent, f'SFC(0x{chipkey:04X})', crc_ok, ent['name']))

        if ent['index'] != 0:
            break
        cur += ent['size']

    if vm_off is not None and vm_off != sfc_end:
        print(f'Warning: VM offset 0x{vm_off:X} != assumed 0x{sfc_end:X}')

    print('\n=== Unpacked Partition / File Table ===')
    for scope, ent, enc, crc_ok, target in records:
        crc_str = 'N/A' if crc_ok is None else ('OK' if crc_ok else f'MISMATCH(exp=0x{ent["data_crc"]:04X})')
        print(f'[{scope:8}] {ent["name"]:16} | flash=0x{ent["data_offset"]:06X} | size={ent["data_size"]:7} | flags=0x{ent["flags"]:02X} | enc={enc:18} | crc={crc_str:8} -> {target}')


if __name__ == '__main__':
    main()
