import argparse
import re
import sys
from pathlib import Path


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def main() -> None:
    root = repo_root()
    ap = argparse.ArgumentParser(description='Disassemble unpacked app.bin using pi32v2-isa.')
    ap.add_argument(
        '--app',
        type=Path,
        default=root / 'work' / 'unpacked' / 'app.bin',
        help='Input decrypted app.bin (default: work/unpacked/app.bin)',
    )
    ap.add_argument(
        '--out',
        type=Path,
        default=root / 'work' / 'unpacked' / 'app.asm',
        help='Output disassembly path (default: work/unpacked/app.asm)',
    )
    ap.add_argument(
        '--base-addr',
        type=lambda x: int(x, 0),
        default=0x01E00120,
        help='XIP load base address (default: 0x01E00120)',
    )
    ap.add_argument(
        '--tools-dir',
        type=Path,
        default=root / 'third_party',
        help='Directory containing pi32v2-isa (default: third_party/)',
    )
    ap.add_argument('--index', action='store_true', help='Print quick index of audio/UAC symbols')
    args = ap.parse_args()

    isa_repo = args.tools_dir / 'pi32v2-isa'
    if not isa_repo.exists():
        raise FileNotFoundError(f'pi32v2-isa not found at {isa_repo}. Run scripts/setup_deps.ps1 first.')
    sys.path.insert(0, str(isa_repo))

    from pi32v2isa import table as tablemod, objdump, elf

    app_data = args.app.read_bytes()
    tab = tablemod.load()
    dec = objdump.decoder_for(tab, mcpu='r3')

    class FakeSym:
        def __init__(self, value, name):
            self.value = value
            self.size = 0
            self.name = name
            self.shndx = 1
            self.type = elf.STT_NOTYPE

    class FakeSection:
        def __init__(self, addr, data):
            self.index = 1
            self.name = '.text'
            self.addr = addr
            self.offset = 0
            self.length = len(data)
            self.data = data
            self.flags = elf.SHF_EXECINSTR | elf.SHF_ALLOC
            self.type = elf.SHT_PROGBITS
            self.relocs = []

    class FakeObj:
        e_type = 2
        e_machine = elf.EM_PI32V2

    class FakeFile:
        def __init__(self, data):
            self.path = str(args.app.name)
            self.data = data
            self.obj = FakeObj()
            self.sections = [FakeSection(args.base_addr, data)]
            self.symbols = [FakeSym(args.base_addr, '.text')]
            self.machine = elf.EM_PI32V2

    ff = FakeFile(app_data)
    dis = objdump.Disassembler(ff, dec, {})
    asm_text = dis.run(ff.sections)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(asm_text, encoding='utf-8')
    print(f'Wrote {args.out} ({len(asm_text.splitlines())} lines)')

    if args.index:
        lines = asm_text.splitlines()
        patterns = {
            '0x20c / 524 (CFG_AUDIO_ID)': re.compile(r'\b(?:0x20[cC]|524)\b'),
            '0x56 / 86 (CFG_MUSIC_VOL)': re.compile(r'\b(?:0x56|86)\b'),
            '0x01e47f88 (pc.*)': re.compile(r'(?:1e47f88|31752072)'),
            '0x01e47f18 (power_on.*)': re.compile(r'(?:1e47f18|31751960)'),
            '0x01e49dxx (UAC desc)': re.compile(r'(?:1e49d|31759[6789])'),
        }
        for label, pat in patterns.items():
            hits = [l for l in lines if pat.search(l)]
            print(f'\n=== {label}: {len(hits)} hits ===')
            for h in hits[:20]:
                print(' ', h)


if __name__ == '__main__':
    main()
