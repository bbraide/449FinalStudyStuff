# Lec15: Data Encoding — Study Guide

## Why Malware Uses Encoding
Malware encodes its strings and data so static analysis tools like `strings.exe` can't read them. Instead of seeing `"cmd.exe"` or `"http://evil.com"`, analysts see gibberish — hiding the malware's true capabilities!

---

## XOR Encoding

The simplest and most common malware encoding technique. Each byte of the string is XORed against a **key** value:

**Encoding:**
```
Original:  H     e     l     l     o
Bytes:     0x48  0x65  0x6C  0x6C  0x6F
Key:       0xAA  0xAA  0xAA  0xAA  0xAA
           ↓     ↓     ↓     ↓     ↓
Encoded:   0xE2  0xCF  0xC6  0xC6  0xC5  ← gibberish to static analysis!
```

**Decoding (at runtime):**
```
0xE2 XOR 0xAA = 0x48 = 'H'   ← original byte restored!
```

**The magic property of XOR:**
`A XOR B = C` and `C XOR B = A`

XORing twice with the same key always restores the original — so encoding and decoding use the exact same operation!

**Do you need to memorize exact XOR byte mappings?** No! Just know what XOR encoding is, how to recognize it, the magic property, and how to decode it with FLOSS/CyberChef.

**How analysts detect it:**
- **FLOSS** automatically extracts XOR decoded strings
- **CyberChef** can brute force the key
- In Ghidra/IDA: look for a loop with `XOR [register], immediate_value` — that's the decoding routine!
- Single-byte XOR keys are most common (one fixed value like `0xAA`)

**What the decoding loop looks like in Ghidra:**

Assembly view:
```asm
00401020   MOV ECX, 0x5           ; loop counter (5 bytes to decode)
00401025   MOV ESI, 0x00403000    ; pointer to encoded string
0040102A   XOR byte ptr [ESI], 0xAA  ; ← decode one byte with key 0xAA
0040102D   INC ESI                ; move to next byte
0040102E   DEC ECX                ; decrement counter
0040102F   JNZ 0040102A           ; loop back if not done
```

Decompiler view:
```c
int i = 0;
while (i < 5) {
    encoded_string[i] = encoded_string[i] ^ 0xAA;
    i++;
}
```

Dead giveaways: a **loop** + **XOR with an immediate value (the key)** + operating on **each byte sequentially**!

---

## Base64 Encoding

Converts binary data into printable ASCII characters using a 64-character alphabet:
`A-Z`, `a-z`, `0-9`, `+`, `/`

**Example — encoding "Claude":**

Step 1: Convert each character to 8-bit binary:
```
C = 01000011
l = 01101100
a = 01100001
u = 01110101
d = 01100100
e = 01100101
```

Step 2: Squish all bits together:
```
01000011 01101100 01100001 01110101 01100100 01100101
```

Step 3: Re-group into 6-bit chunks:
```
010000 | 110110 | 110001 | 100001 | 011101 | 010110 | 010001 | 100101
```

Step 4: Map to Base64 alphabet:
```
010000 = 16 = 'Q'
110110 = 54 = '2'
110001 = 49 = 'x'
100001 = 33 = 'h'
011101 = 29 = 'd'
010110 = 22 = 'W'
010001 = 17 = 'R'
100101 = 37 = 'l'
```

**"Claude" → `Q2xhdWRl`** ✅

No `=` padding needed — 6 characters = 48 bits = exactly 8 six-bit chunks, perfectly divisible!

**Giveaways in static analysis:**
- Strings ending in `=` or `==` (padding characters)
- Long strings containing only `A-Z`, `a-z`, `0-9`, `+`, `/`
- String length always divisible by 4

**How analysts decode it:**
- **CyberChef** → "From Base64" operation — decoded in seconds!

---

## Key Differences

| | XOR | Base64 |
|---|---|---|
| Purpose | Hide data from static analysis | Encode binary as printable text |
| Reversible? | Yes — XOR with same key | Yes — standard decoding |
| Giveaway in strings | No readable strings visible | `=` padding, long alphanumeric string |
| Giveaway in code | XOR loop in Ghidra/IDA | Base64 alphabet string in binary |
| Tool to decode | FLOSS, CyberChef | CyberChef |

---

## Tools

**FLOSS (FireEye Labs Obfuscated String Solver)**
- Goes beyond `strings.exe` — extracts obfuscated and XOR-encoded strings automatically
- Also extracts stack strings that malware builds character by character to avoid detection
- Used in **basic static analysis** (no execution needed)

**CyberChef**
- Browser-based Swiss Army knife for encoding/decoding
- Can decode Base64, XOR with a known key, brute force XOR keys, and much more
- Analysts paste the encoded data → apply the right operation → get decoded output

---

## Connection to Other Topics
- **Lec01** — `strings.exe` only finds plaintext strings; FLOSS is needed when XOR encoding is present
- **Lec14** — anti-disassembly hides code structure; data encoding hides string content — both are evasion techniques!
- **Lec08-09** — XOR decoding loops are commonly found and analyzed in Ghidra/IDA
