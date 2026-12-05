                      
                                                    
import hashlib
import json
import struct
import subprocess
import sys
from collections import Counter
from pathlib import Path

from des import (BAD_KEYS, validate_key, round_keys, des_block, xor_bytes,
                 pad, cbc_encrypt, cbc_decrypt_raw, mac)

ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'results'
KEY = '133457799BBCDFF1'
MAC_KEY = '0123456789ABCDEF'


def cli(*args, code=0):
    p = subprocess.run([sys.executable, str(ROOT / 'des.py'), *map(str, args)],
                       capture_output=True, text=True)
    assert p.returncode == code, (args, p.returncode, p.stderr)
    return p.stdout.strip()


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bmp():
                                                    
    w = h = 16
    pixels = bytes([40, 160, 240] * (w // 2) + [210, 80, 30] * (w // 2)) * h
    header = struct.pack('<2sIHHI', b'BM', 54 + len(pixels), 0, 0, 54)
    header += struct.pack('<IiiHHIIiiII', 40, w, h, 1, 24, 0,
                          len(pixels), 2835, 2835, 0, 0)
    return header + pixels


def flip(data, bit):
    n = int.from_bytes(data, 'big') ^ (1 << (len(data)*8-1-bit))
    return n.to_bytes(len(data), 'big')


def distance(a, b):
    return (int.from_bytes(a, 'big') ^ int.from_bytes(b, 'big')).bit_count()


def histogram_svg(text_counts, key_counts):
                                                           
    a, b = Counter(text_counts), Counter(key_counts)
    lo, hi = min(a.keys() | b.keys()), max(a.keys() | b.keys())
    top = max(max(a.values()), max(b.values()))
    width, height = 900, 420
    step = 790 / (hi-lo+1)
    s = ['<svg xmlns="http://www.w3.org/2000/svg" width="900" height="420" viewBox="0 0 900 420">',
         '<rect width="900" height="420" fill="white"/>',
         '<g font-family="sans-serif" font-size="12" fill="black">',
         '<text x="450" y="25" text-anchor="middle" font-size="18">DES avalanche effect</text>',
         '<path d="M55 40 V335 H845" stroke="black" fill="none"/>']
    for y in range(top+1):
        pos = 335-y*280/top
        s.append(f'<path d="M55 {pos} H845" stroke="#dddddd"/><text x="45" y="{pos+4}" text-anchor="end">{y}</text>')
    for n in range(lo, hi+1):
        x = 55 + (n-lo)*step
        for j, counts in enumerate((a,b)):
            bar = counts[n]*280/top
            color = ('#555555', '#aaaaaa')[j]
            s.append(f'<rect x="{x+step*(0.1+j*0.4)}" y="{335-bar}" width="{step*0.38}" height="{bar}" fill="{color}"/>')
        s.append(f'<text x="{x+step/2}" y="352" text-anchor="middle">{n}</text>')
    s.extend(['<text x="450" y="376" text-anchor="middle">Changed ciphertext bits</text>',
              '<rect x="255" y="392" width="14" height="14" fill="#555555"/><text x="275" y="404">Plaintext (64)</text>',
              '<rect x="465" y="392" width="14" height="14" fill="#aaaaaa"/><text x="485" y="404">Key (56 effective bits)</text>',
              '</g></svg>'])
    (OUT / 'avalanche.svg').write_text('\n'.join(s), encoding='utf-8')


def main():
    OUT.mkdir(exist_ok=True)
    k, mk = validate_key(KEY), validate_key(MAC_KEY)
    keys, mkeys = round_keys(k), round_keys(mk)
    p = bytes.fromhex('0123456789ABCDEF')
    trace = cli('trace', KEY, p.hex())
    assert trace.endswith('85E813540F0AB405')
    assert des_block(bytes.fromhex('85E813540F0AB405'), keys[::-1]) == p
    trace2 = cli('trace', MAC_KEY, b'Now is t'.hex())
    assert trace2.endswith('3FA40E8A984D4815')
    msg = b'Now is the time for all '
    iv = bytes.fromhex('1234567890ABCDEF')
    c = cbc_encrypt(msg, mkeys, iv)
    assert c[:24].hex().upper() == 'E5C7CDDE872BF27C43E934008C389C0F683788499A7C05F6'
    assert mac(msg, mk).hex().upper() == '11B27D834A55577B'
    assert mac(b'', mk).hex().upper() == '086F9A1D74C94D4E'
    chain = []
    prev = iv
    for i in range(0, len(c), 8):
        block = pad(msg)[i:i+8]
        current = c[i:i+8]
        chain.append([x.hex().upper() for x in (block, prev, xor_bytes(block, prev), current)])
        prev = current
    samples = {'empty.bin': b'', 'one.bin': b'A', 'eight.bin': b'12345678',
               'seventeen.bin': bytes(range(17)), 'image.bmp': bmp(),
               'text.txt': 'Перевірка шифрування DES. Українська мова.\n'.encode('utf-8')}
    rows = []
    for name, content in samples.items():
        src, enc, dec = (OUT / (name + suffix) for suffix in ('', '.enc', '.dec'))
        src.write_bytes(content)
        cli('enc', KEY, src, enc)
        cli('dec', KEY, enc, dec)
        a, b = sha(src), sha(dec)
        assert a == b and src.read_bytes() == dec.read_bytes()
        assert enc.stat().st_size == 8 + len(pad(content))
        rows.append(dict(name=name, size=len(content), encrypted=enc.stat().st_size,
                         original_sha=a, decrypted_sha=b, status='OK'))
    src = OUT / 'text.txt'
    tag = cli('mac', MAC_KEY, src)
    assert cli('verify', MAC_KEY, src, tag) == 'OK'
    changed = OUT / 'changed.txt'
    changed.write_bytes(flip(src.read_bytes(), 0))
    assert cli('verify', MAC_KEY, changed, tag, code=1) == 'FAIL'
    assert cli('verify', KEY, src, tag, code=1) == 'FAIL'
    for bad in BAD_KEYS | {'123457799BBCDFF1', '1234', 'GGGGGGGGGGGGGGGG'}:
        cli('mac', bad, src, code=2)
                                                
    enc = OUT / 'text.txt.enc'
    enc2 = OUT / 'text_second.enc'
    cli('enc', KEY, src, enc2)
    assert enc.read_bytes()[:8] != enc2.read_bytes()[:8]
                                                             
    etag = cli('mac', MAC_KEY, enc)
    assert cli('verify', MAC_KEY, enc, etag) == 'OK'
    restored = OUT / 'etm_restored.txt'
    cli('dec', KEY, enc, restored)
    assert sha(src) == sha(restored)
    corrupt = OUT / 'etm_changed.enc'
    corrupt.write_bytes(flip(enc.read_bytes(), 0))
    assert cli('verify', MAC_KEY, corrupt, etag, code=1) == 'FAIL'
                                             
                                                                      
    base = des_block(p, keys)
    text_counts = [distance(base, des_block(flip(p, i), keys)) for i in range(64)]
    key_counts, parity_counts = [], []
    for i in range(64):
                                                                            
        changed_key = flip(k, i)
        if i % 8 != 7:
            changed_key = flip(changed_key, i//8*8+7)
            validate_key(changed_key.hex())
        d = distance(base, des_block(p, round_keys(changed_key)))
        (parity_counts if i % 8 == 7 else key_counts).append(d)
    assert parity_counts == [0]*8
    histogram_svg(text_counts, key_counts)
                                                                  
    data = b'BLOCK001BLOCK002BLOCK003BLOCK004'
    ct = cbc_encrypt(data, keys, iv)
    modified = flip(ct, 64)                             
    after = cbc_decrypt_raw(modified, keys, iv)
    before = pad(data)
    errors = []
    for i in range(0, len(before), 8):
        a, b = before[i:i+8], after[i:i+8]
        errors.append([a.hex().upper(), b.hex().upper(), distance(a,b)])
    assert [r[2] for r in errors][0] == 0
    assert errors[1][2] > 0 and errors[2][2] == 1
    assert xor_bytes(before[16:24], after[16:24]) == bytes.fromhex('8000000000000000')
    assert before[24:] == after[24:]
    result = dict(trace=trace, second=trace2.splitlines()[-1], chain=chain,
                  mac=mac(msg,mk).hex().upper(), empty_mac=mac(b'',mk).hex().upper(),
                  files=rows, tag=tag, ivs=[enc.read_bytes()[:8].hex().upper(), enc2.read_bytes()[:8].hex().upper()],
                  etm_tag=etag, etm_sha=sha(restored), text_counts=text_counts,
                  key_counts=key_counts, parity_counts=parity_counts, errors=errors,
                  error_cipher=ct.hex().upper(), changed_cipher=modified.hex().upper())
    (OUT / 'test_results.json').write_text(json.dumps(result, indent=2), encoding='utf-8')
    print(trace)
    print('All 5 standard vectors: OK')
    for row in rows:
        print(row['name'], row['size'], '->', row['encrypted'], 'bytes; SHA-256:', row['original_sha'], 'OK')
    print('MAC: OK / changed file: FAIL / wrong key: FAIL')
    print('Invalid keys: rejected; two IVs differ; Encrypt-then-MAC: OK')
    print('Avalanche means:', sum(text_counts)/64, sum(key_counts)/56)
    print('CBC errors per block:', [r[2] for r in errors])
    print('ALL TESTS PASSED')


if __name__ == '__main__':
    main()
