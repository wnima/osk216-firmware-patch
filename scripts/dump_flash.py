import argparse
import hashlib
import sys
import time
from pathlib import Path

import yaml
from tqdm import tqdm


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def main() -> None:
    root = repo_root()
    ap = argparse.ArgumentParser(description='Dump full SPI NOR flash from connected OSK216 (JieLi BR25).')
    ap.add_argument(
        '--out',
        type=Path,
        default=root / 'work' / 'osk216_br25_flash.bin',
        help='Output flash dump path (default: work/osk216_br25_flash.bin)',
    )
    ap.add_argument(
        '--tools-dir',
        type=Path,
        default=root / 'third_party',
        help='Directory containing jl-uboot-tool (default: third_party/)',
    )
    ap.add_argument('--no-reboot', action='store_true', help='Stay in loader mode instead of rebooting back to app')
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
        chipspec = jl_chips[chipname]
        print(f'Chip: {chipname.upper()} - {"/".join(chipspec["name"])} series')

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
            print(f'Uploading {spec["file"]} to 0x{address:X} (menglicrypt={menglicrypt}, block_size={block_size})...')
            with open(dataroot / spec['file'], 'rb') as f:
                while True:
                    block = f.read(block_size)
                    if block == b'':
                        break
                    if menglicrypt:
                        block = cipher_bytes(jl_crc_cipher, block)
                    uboot.mem_write(address, block)
                    address += len(block)

            arg = 0x0001  # SPI NOR, default clkdiv, 3-wire SPI
            print(f'Running loader at 0x{spec["address"]:X} with arg 0x{arg:04X}...')
            uboot.mem_jump(spec['address'], arg)
            print('Loader installed!')

        loader = JL_LoaderV2(dev.dev)
        # Note: Do NOT call maskrom_id(), version(), or read_id() on br25loader.bin; they cause USB timeout.
        chipkey = loader.chip_key()
        print(f'Chip key: 0x{chipkey:04X}')

        ondev = loader.online_device()
        print(f'Online device: type=0x{ondev["type"]:02X}, id=0x{ondev["id"]:08X}')

        try:
            io_max = loader.usb_buffer_size()
            print(f'USB buffer size: {io_max}')
        except Exception as e:
            io_max = 512
            print(f'usb_buffer_size failed ({e}), using 512')

        if ondev['type'] not in (0x03, 0x16):
            print(f'ERROR: Unexpected online device type 0x{ondev["type"]:02X} (expected SPI NOR 0x03/0x16)')
            sys.exit(2)

        raw_id = ondev['id']
        if 0x10 <= (raw_id & 0xFF) <= 0x18:
            jedec = raw_id & 0xFFFFFF
            density = jedec & 0xFF
        elif (raw_id & 0xFF) == 0 and 0x10 <= ((raw_id >> 8) & 0xFF) <= 0x18:
            jedec = (raw_id >> 8) & 0xFFFFFF
            density = jedec & 0xFF
        else:
            print(f'ERROR: Unrecognized JEDEC flash ID in online_device(): {ondev}')
            sys.exit(3)

        flash_size = 1 << density
        print(f'Detected SPI NOR Flash ID: 0x{jedec:06X}, capacity: {flash_size} bytes ({flash_size // 1024} KiB)')

        args.out.parent.mkdir(parents=True, exist_ok=True)
        print(f'Dumping {flash_size} bytes to {args.out}...')
        sha = hashlib.sha256()
        addr = 0
        rem = flash_size
        with open(args.out, 'wb') as out_f, tqdm(desc='Reading', total=flash_size, unit='B', unit_scale=True, unit_divisor=1024) as tq:
            while rem > 0:
                chunk = loader.flash_read(addr, min(rem, io_max))
                out_f.write(chunk)
                sha.update(chunk)
                n = len(chunk)
                addr += n
                rem -= n
                tq.update(n)
            out_f.flush()

        print(f'Dump complete! SHA-256: {sha.hexdigest()}')
        if not args.no_reboot:
            try:
                loader.run_app(1)
                print('Rebooted device back to normal app mode.')
            except Exception as e:
                print(f'run_app(1) finished/disconnected (normal during reset): {e}')


if __name__ == '__main__':
    main()
