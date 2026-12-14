import argparse
import re
import sys
from pathlib import Path


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def main() -> None:
    root = repo_root()
    ap = argparse.ArgumentParser(description='Print annotated PI32v2 disassembly ranges from app.asm.')
    ap.add_argument(
        '--asm',
        type=Path,
        default=root / 'work' / 'unpacked' / 'app.asm',
        help='Path to app.asm (default: work/unpacked/app.asm)',
    )
    ap.add_argument('ranges', nargs='+', help='Hex address ranges such as 1e39540-1e39668')
    args = ap.parse_args()

    lines = args.asm.read_text(encoding='utf-8').splitlines()
    line_re = re.compile(r'^\s*([0-9a-f]+):\s+([0-9a-f ]+?)\s{2,}(.*)$')
    branch_re = re.compile(r'\b(call|goto|gotoss|if \([^)]+\) goto|dbnz\s+r\d+,)\s+(-?\d+)\b')

    parsed = []
    for line in lines:
        m = line_re.match(line)
        if m:
            addr = int(m.group(1), 16)
            hexbytes = m.group(2).strip().split()
            insn_len = len(hexbytes)
            text = m.group(3)
            bm = branch_re.search(text)
            extra = ''
            if bm:
                rel = int(bm.group(2))
                target = (addr + insn_len + rel) & ~1
                extra = f'  ; -> 0x{target:07x}'

            def hex_imm(hm):
                val = int(hm.group(1))
                if abs(val) >= 0x100:
                    return f'{hm.group(0)} (0x{val & 0xFFFFFFFF:x})'
                return hm.group(0)

            text_disp = text if bm else re.sub(r'=\s*(-?\d+)\b', hex_imm, text)
            parsed.append((addr, f'{addr:07x}:  {" ".join(hexbytes):<18} {text_disp}{extra}'))
        else:
            parsed.append((None, line))

    for arg in args.ranges:
        a, b = arg.split('-')
        start_addr, end_addr = int(a, 16), int(b, 16)
        print(f'=== 0x{start_addr:07x} .. 0x{end_addr:07x} ===')
        for addr, txt in parsed:
            if addr is not None and start_addr <= addr <= end_addr:
                print(txt)


if __name__ == '__main__':
    main()
