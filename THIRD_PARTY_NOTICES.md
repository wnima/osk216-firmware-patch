# Third-Party Notices

This project incorporates or builds upon the following open-source projects:

## 1. kagaimiq/jl-uboot-tool (MIT License)
- Repository: https://github.com/kagaimiq/jl-uboot-tool
- Included binary & protocol reference: `data/br25loader.bin` (11,264 bytes) and the JieLi USB Mass Storage / UBOOT / Loader v2 SCSI command protocol and MengLi cipher.

```text
MIT License

Copyright (c) 2023 Andrey Grigoryev (kagaimiq)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## 2. kagaimiq/jl-misctools
- Repository: https://github.com/kagaimiq/jl-misctools
- Reference for JLFS entry format, `jl_crc16` (CRC-16/XMODEM), `jl_enc_cipher`, `jl_sfc_cipher`, and `isd_config.ini` chip-key decoding.

## 3. jvitkauskas/pi32v2-isa
- Repository: https://github.com/jvitkauskas/pi32v2-isa
- Reference for PI32v2 instruction decoding and full `app.bin` disassembly verification.
