"""Pure-Python QR Code (Version 1-14, Byte mode, ECC L) SVG generator — zero third-party deps."""

# GF(256) with polynomial 0x11d
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _gf_mul(a: int, b: int) -> int:
    return 0 if a == 0 or b == 0 else _EXP[_LOG[a] + _LOG[b]]


def _rs_gen(deg: int) -> list[int]:
    g = [1]
    for i in range(deg):
        nxt = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            nxt[j] ^= c
            nxt[j + 1] ^= _gf_mul(c, _EXP[i])
        g = nxt
    return g


def _rs_rem(data: list[int], deg: int) -> list[int]:
    gen = _rs_gen(deg)
    buf = data + [0] * deg
    for i in range(len(data)):
        coef = buf[i]
        if coef != 0:
            for j in range(1, len(gen)):
                buf[i + j] ^= _gf_mul(gen[j], coef)
    return buf[len(data):]


# (version, total_codewords, ec_per_block, blocks_spec [(count, data_cw)], align_centers)
_VERSIONS_L = [
    (1, 26, 7, [(1, 19)], []),
    (2, 44, 10, [(1, 34)], [6, 18]),
    (3, 70, 15, [(1, 55)], [6, 22]),
    (4, 100, 20, [(1, 80)], [6, 26]),
    (5, 134, 26, [(1, 108)], [6, 30]),
    (6, 172, 18, [(2, 68)], [6, 34]),
    (7, 196, 20, [(2, 78)], [6, 22, 38]),
    (8, 242, 24, [(2, 97)], [6, 24, 42]),
    (9, 292, 30, [(2, 116)], [6, 26, 46]),
    (10, 346, 18, [(2, 68), (2, 69)], [6, 28, 50]),
    (11, 404, 20, [(4, 81)], [6, 30, 54]),
    (12, 466, 24, [(2, 92), (2, 93)], [6, 32, 58]),
    (13, 532, 26, [(4, 107)], [6, 34, 62]),
    (14, 581, 30, [(3, 115), (1, 116)], [6, 26, 46, 66]),
]


def _encode_qr_matrix(text: str) -> list[list[int]]:
    raw = text.encode("utf-8")
    spec = None
    for row in _VERSIONS_L:
        ver, _, _, blocks, _ = row
        cap = sum(c * d for c, d in blocks)
        hdr_bits = 4 + (8 if ver < 10 else 16)
        if (hdr_bits + len(raw) * 8) <= cap * 8:
            spec = row
            break
    if spec is None:
        raise ValueError("QR text too long")

    ver, _, ec_len, blocks, align = spec
    data_cap = sum(c * d for c, d in blocks)
    bits: list[int] = []

    def push(val: int, nbits: int):
        for i in range(nbits - 1, -1, -1):
            bits.append((val >> i) & 1)

    push(0b0100, 4)  # Byte mode
    push(len(raw), 8 if ver < 10 else 16)
    for b in raw:
        push(b, 8)
    rem = data_cap * 8 - len(bits)
    push(0, min(4, rem))
    while len(bits) % 8 != 0:
        bits.append(0)
    codewords = []
    for i in range(0, len(bits), 8):
        v = 0
        for j in range(8):
            v = (v << 1) | bits[i + j]
        codewords.append(v)
    pad = [0xEC, 0x11]
    pi = 0
    while len(codewords) < data_cap:
        codewords.append(pad[pi % 2])
        pi += 1

    # Split into blocks and compute RS
    data_blocks = []
    ec_blocks = []
    pos = 0
    for cnt, dcw in blocks:
        for _ in range(cnt):
            blk = codewords[pos:pos + dcw]
            pos += dcw
            data_blocks.append(blk)
            ec_blocks.append(_rs_rem(blk, ec_len))

    final_cw = []
    max_d = max(len(b) for b in data_blocks)
    for i in range(max_d):
        for b in data_blocks:
            if i < len(b):
                final_cw.append(b[i])
    for i in range(ec_len):
        for b in ec_blocks:
            final_cw.append(b[i])

    size = ver * 4 + 17
    mat = [[-1] * size for _ in range(size)]
    func = [[False] * size for _ in range(size)]

    def set_f(r, c, v):
        if 0 <= r < size and 0 <= c < size:
            mat[r][c] = 1 if v else 0
            func[r][c] = True

    def finder(r0, c0):
        for r in range(-1, 8):
            for c in range(-1, 8):
                rr, cc = r0 + r, c0 + c
                if 0 <= rr < size and 0 <= cc < size:
                    in_outer = 0 <= r <= 6 and 0 <= c <= 6
                    on_border = r in (0, 6) or c in (0, 6)
                    in_center = 2 <= r <= 4 and 2 <= c <= 4
                    set_f(rr, cc, in_outer and (on_border or in_center))

    finder(0, 0)
    finder(0, size - 7)
    finder(size - 7, 0)

    # Timing
    for i in range(8, size - 8):
        set_f(6, i, i % 2 == 0)
        set_f(i, 6, i % 2 == 0)

    # Alignment patterns
    for r0 in align:
        for c0 in align:
            if func[r0][c0]:
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    set_f(r0 + dr, c0 + dc, max(abs(dr), abs(dc)) in (0, 2))

    # Reserve format info & dark module
    for i in range(9):
        if i != 6:
            set_f(8, i, 0)
            set_f(i, 8, 0)
    for i in range(8):
        set_f(8, size - 1 - i, 0)
        set_f(size - 1 - i, 8, 0)
    set_f(size - 8, 8, 1)

    # Version info (>= 7)
    if ver >= 7:
        vbits = ver << 12
        r = vbits
        for i in range(5, -1, -1):
            if r & (1 << (i + 12)):
                r ^= 0x1F25 << i
        vcode = vbits | r
        for i in range(18):
            bit = (vcode >> i) & 1
            a, b = size - 11 + (i % 3), i // 3
            set_f(a, b, bit)
            set_f(b, a, bit)

    # Place data bits
    dbits = []
    for cw in final_cw:
        for i in range(7, -1, -1):
            dbits.append((cw >> i) & 1)
    bi = 0
    up = True
    c = size - 1
    while c > 0:
        if c == 6:
            c -= 1
        rows = range(size - 1, -1, -1) if up else range(size)
        for r in rows:
            for dc in (0, -1):
                cc = c + dc
                if not func[r][cc]:
                    bit = dbits[bi] if bi < len(dbits) else 0
                    bi += 1
                    # Mask 0: (r + cc) % 2 == 0
                    mat[r][cc] = bit ^ (1 if (r + cc) % 2 == 0 else 0)
        up = not up
        c -= 2

    # Format info: ECC L (01) + Mask 0 (000) -> 01000 -> precomputed 15-bit format string 0x77C4
    fmt = 0x77C4
    for i in range(6):
        mat[8][i] = (fmt >> (14 - i)) & 1
    mat[8][7] = (fmt >> 8) & 1
    mat[8][8] = (fmt >> 7) & 1
    mat[7][8] = (fmt >> 6) & 1
    for i in range(6):
        mat[5 - i][8] = (fmt >> (5 - i)) & 1
    for i in range(8):
        mat[8][size - 1 - i] = (fmt >> i) & 1
    for i in range(7):
        mat[size - 7 + i][8] = (fmt >> (14 - i)) & 1
    mat[size - 8][8] = 1
    return mat


def qr_svg(text: str) -> str:
    mat = _encode_qr_matrix(text)
    n = len(mat)
    q = 4
    total = n + 2 * q
    rects = []
    for r in range(n):
        for c in range(n):
            if mat[r][c]:
                rects.append(f'<rect x="{c+q}" y="{r+q}" width="1" height="1"/>')
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total} {total}" shape-rendering="crispEdges">'
        f'<rect width="{total}" height="{total}" fill="#ffffff"/>'
        f'<g fill="#000000">{"".join(rects)}</g></svg>'
    )
