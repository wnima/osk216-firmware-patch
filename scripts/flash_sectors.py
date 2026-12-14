import argparse
import sys
import time
from pathlib import Path

import yaml

DEFAULT_SECTORS = [0x002000, 0x03B000, 0x03C000, 0x044000, 0x04B000, 0x060000]
SECTOR_SIZE = 4096
WRITE_CHUNK = 512
FLASH_SIZE = 524288
EXPECTED_KEY = 0x3496
EXPECTED_ONDEV = {'type': 0x03, 'id': 0x00856013}


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def parse_sectors(spec: str):
    out = []
    for part in spec.split(','):
        part = part.strip()
        if part:
            out.append(int(part, 0))
    return out


def main() -> None:
    root = repo_root()
    ap = argparse.ArgumentParser(description='Safely flash only modified 4 KiB sectors to OSK216 BR25.')
    grp = ap.add_mutually_exclusive_group(required=True)
    grp.add_argument('--restore', action='store_true', help='Restore original flash image (--backup)')
    grp.add_argument('--file', type=Path, help='Patched 512 KiB flash image path')
    ap.add_argument(
        '--backup',
        type=Path,
        default=root / 'work' / 'osk216_br25_flash.bin',
        help='Original backup image path used by --restore (default: work/osk216_br25_flash.bin)',
    )
    ap.add_argument(
        '--sectors',
        default=','.join(f'0x{s:06X}' for s in DEFAULT_SECTORS),
        help='Comma-separated 4 KiB sector addresses to check/flash',
    )
    ap.add_argument(
        '--tools-dir',
        type=Path,
        default=root / 'third_party',
        help='Directory containing jl-uboot-tool (default: third_party/)',
    )
    args = ap.parse_args()

    uboot_repo = args.tools_dir / 'jl-uboot-tool'
    dataroot = uboot_repo / 'data'
    if not uboot_repo.exists():
        raise FileNotFoundError(f'jl-uboot-tool not found at {uboot_repo}. Run scripts/setup_deps.ps1 first.')
    sys.path.insert(0, str(uboot_repo))

    from jldevfind import find_jl_devices
    from scsiio import SCSIDev
    from jltech.uboot import JL_MSCDevice, JL_UBOOT, JL_LoaderV2
    from jltech.cipher import cipher_bytes, jl_crc_cipher

    target_path = args.backup if args.restore else args.file
    sectors = parse_sectors(args.sectors)
    assert len(sectors) > 0, 'Sector list must not be empty'
    assert all(0x002000 <= s < FLASH_SIZE and (s % SECTOR_SIZE) == 0 for s in sectors), (
        f'Unsafe or unaligned sector address in {[hex(s) for s in sectors]} (0x000000..0x001FFF is protected)'
    )

    target_data = target_path.read_bytes()
    assert len(target_data) == FLASH_SIZE, f'Expected 512 KiB image, got {len(target_data)} bytes'
    print(f'Target image: {target_path} ({len(target_data)} bytes)')
    print(f'Target sectors: {[f"0x{s:06X}" for s in sectors]}')

    jl_chips = yaml.load((dataroot / 'chips.yaml').read_text(encoding='utf-8'), Loader=yaml.SafeLoader)
    jl_usb_loaders = yaml.load((dataroot / 'usb-loaders.yaml').read_text(encoding='utf-8'), Loader=yaml.SafeLoader)

    devs = find_jl_devices()
    print('Detected devices:', devs)
    uboot_devs = [d for d in devs if 'UBOOT' in d['name']]
    if not uboot_devs:
        udisk_devs = [d for d in devs if 'UDISK' in d['name']]
        if not udisk_devs:
            print('ERROR: No UBOOT or UDISK device found!')
            sys.exit(1)
        udisk_path = udisk_devs[0]['path']
        print(f'Switching {udisk_path} from UDISK to UBOOT via 0xFC0A...')
        with SCSIDev(udisk_path) as sdev:
            try:
                JL_LoaderV2(sdev).online_device()
            except Exception as e:
                print(f'Expected reset exception during switch: {e}')
        deadline = time.time() + 10.0
        while time.time() < deadline:
            time.sleep(0.3)
            devs = find_jl_devices()
            uboot_devs = [d for d in devs if 'UBOOT' in d['name']]
            if uboot_devs:
                break
        if not uboot_devs:
            print('ERROR: Timed out waiting for UBOOT device! Last seen:', devs)
            sys.exit(1)
        time.sleep(0.5)

    devpath = uboot_devs[0]['path']
    print(f'Connecting to {devpath}...')

    with JL_MSCDevice(devpath) as dev:
        vendor, product, prodrev = dev.inquiry()
        print(f'Inquiry: vendor={vendor!r}, product={product!r}, rev={prodrev!r}')
        chipname = vendor.lower()
        assert chipname == 'br25', f'Unexpected chip {chipname!r}'
        chipspec = jl_chips[chipname]

        uboot = JL_UBOOT(dev.dev)
        if product == 'UBOOT1.00':
            spec = jl_usb_loaders[chipname]
            menglicrypt = False
            if 'uboot1.00' in chipspec and 'quirks' in chipspec['uboot1.00']:
                menglicrypt = chipspec['uboot1.00']['quirks'].get('memory-rw-mengli-crypt') is True
            cipher = spec.get('encryption', 'none')
            menglicrypt = (not menglicrypt and cipher == 'MengLi') or (menglicrypt and cipher != 'MengLi')
            block_size = spec.get('blocksize', 512)
            address = spec['address']
            print(f'Uploading {spec["file"]} to 0x{address:X}...')
            with open(dataroot / spec['file'], 'rb') as f:
                while True:
                    block = f.read(block_size)
                    if block == b'':
                        break
                    if menglicrypt:
                        block = cipher_bytes(jl_crc_cipher, block)
                    uboot.mem_write(address, block)
                    address += len(block)

            uboot.mem_jump(spec['address'], 0x0001)
            print('Loader installed!')

        loader = JL_LoaderV2(dev.dev)

        chipkey = loader.chip_key()
        print(f'Chip key: 0x{chipkey:04X}')
        assert chipkey == EXPECTED_KEY, f'Chip key mismatch: 0x{chipkey:04X} != 0x{EXPECTED_KEY:04X}'

        ondev = loader.online_device()
        print(f'Online device: type=0x{ondev["type"]:02X}, id=0x{ondev["id"]:08X}')
        assert ondev == EXPECTED_ONDEV, f'Online device mismatch: {ondev} != {EXPECTED_ONDEV}'

        for saddr in sectors:
            target_sector = target_data[saddr:saddr + SECTOR_SIZE]
            current_sector = loader.flash_read(saddr, SECTOR_SIZE)
            if current_sector == target_sector:
                print(f'Sector 0x{saddr:06X}: already matches target, skipping.')
                continue

            print(f'Sector 0x{saddr:06X}: erasing 4 KiB...')
            loader.flash_erase_sector(saddr)

            print(f'Sector 0x{saddr:06X}: writing 4096 bytes in {WRITE_CHUNK}B chunks...')
            for off in range(0, SECTOR_SIZE, WRITE_CHUNK):
                loader.flash_write(saddr + off, target_sector[off:off + WRITE_CHUNK])

            readback = loader.flash_read(saddr, SECTOR_SIZE)
            assert readback == target_sector, f'Sector 0x{saddr:06X} read-back verification FAILED!'
            print(f'Sector 0x{saddr:06X}: read-back verified OK!')

        print('All sectors verified! Rebooting device...')
        try:
            loader.run_app(1)
        except Exception as e:
            print(f'run_app(1) disconnected during reboot (expected): {e}')


if __name__ == '__main__':
    main()
