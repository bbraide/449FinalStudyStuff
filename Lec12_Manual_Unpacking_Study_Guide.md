# Lec12: Manual Unpacking — Study Guide

## Core Goal
Let the unpacking stub decrypt the real malware into memory, then **catch execution right at the tail jump** before it reaches the OEP. Dump from memory at that point — now you have the unpacked malware for static analysis!

---

## Anatomy of Packed Malware

```
Packed malware file contains:
├── Unpacking stub (small, visible code — runs first)
└── Encrypted/compressed real malware (gibberish to static analysis)
```

**At runtime:**

1. Unpacking stub runs first → decrypts/decompresses real malware into memory

2. Real malware is now fully restored in memory

3. Stub executes the **tail jump** → jumps to OEP

4. Real malware executes from OEP normally

**Analyst's goal:** intercept execution at step 3, dump memory at that point!

---

## Key Vocabulary

**OEP (Original Entry Point)** — the real entry point of the malware before packing. The unpacking stub's entire job is to get here. Recognized by clean function prologue code (`PUSH EBP / MOV EBP, ESP`) at the target address.

**Tail Jump** — the final jump at the end of the unpacking stub that transfers execution to the OEP. Always jumps to a **completely different section** than where the stub lives — that cross-section jump is the giveaway!

**PUSHAD/PUSHA** — saves all registers onto the stack at the very start of the unpacking stub. The matching **POPAD/POPA** restores them right before the tail jump. So POPAD is your signal that the tail jump is coming immediately after!

**Unpacking Stub** — the small piece of visible code responsible for decrypting/decompressing the real malware at runtime. Always starts at the entry point of the packed file.

**Scylla** — the x32dbg plugin used to dump the unpacked malware from memory and fix its import table once paused at OEP.

---

## How to Identify Packed Malware (pre-analysis)

Before even opening x32dbg, these are the signs in DIE/static analysis:

| Indicator | What it means |
|---|---|
| High entropy in a section | Data is encrypted/compressed |
| VirtualSize >> SizeOfRawData | Section expands massively at runtime — unpacking into memory |
| Very few imports (only LoadLibraryA + GetProcAddress) | Hiding real imports via runtime linking |
| Suspicious section names (UPX0, UPX1) | Known packer signatures |

---

## One-Sentence Summaries

**Method 1 (IDA/Ghidra tail jump):** Open the packed file in IDA/Ghidra, scroll to the end of the unpacking stub section, and find the cross-section jump immediately after `POPAD` — that jump's target is the OEP.

**Method 2 (PUSHAD + hardware breakpoint):** In x32dbg, step through until you find `PUSHAD`, note the ESP value after stepping over it, set a hardware breakpoint on that address, then hit run — execution breaks at `POPAD` right before the tail jump.

**Method 3 (LoadLibrary/GetProcAddress breakpoints):** Set breakpoints on `LoadLibraryA` and `GetProcAddress` in x32dbg, keep running through each hit until they stop firing — the tail jump follows shortly after the final call!

---

## The Three Unpacking Methods

### Method 1 — Find Tail Jump in IDA/Ghidra
Best for: clearly structured packers like UPX

**Steps:**

1. Open packed file in IDA/Ghidra

2. Navigate to the unpacking stub section (where entry point is)

3. Scroll toward the end of that section, following cross-section jumps (red arrows in IDA)

4. Look for **POPA/POPAD** instruction — registers being restored signals stub is finishing

5. The jump immediately after POPAD that targets a **different section** = **tail jump**

6. That jump's target address = **OEP** ✅

---

### Method 2 — PUSHAD + Hardware Breakpoint
Best for: when you can find PUSHAD near the entry point

**Steps:**

1. Open packed file in x32dbg, hit F9 past the system breakpoint to reach the entry point

2. Step through carefully looking for **PUSHAD** — use these rules:
   - See a `CALL`? → **Step into it (F7)** — PUSHAD might be inside
   - See boring `MOV`/`PUSH` setup? → **Step over (F8)**
   - See a loop doing XOR/math? → **Step over the whole loop (F8)** — that's decryption, not what you want
   - Stop the moment you see **PUSHAD**!

3. **Step OVER PUSHAD (F8)** — don't step into it. Note the **ESP value** in the registers panel!

4. Set a **hardware access breakpoint on that ESP address:**
Right click ESP value → Follow in Dump → right click the address in dump panel → Breakpoint → Hardware, Access, DWord

5. Hit run (F9) → execution breaks when POPAD touches that ESP address — right before the tail jump

6. The tail jump target = **OEP** ✅

**Why this works:**
```
PUSHAD → saves all registers, ESP moves DOWN by 32 bytes (8 registers × 4 bytes)
... unpacking happens ...
POPAD  → restores all registers, ESP moves back UP
         touching that original ESP address → breakpoint fires! 💥
```
Think of it like setting a tripwire at the exact spot PUSHAD left off — POPAD has to cross it on the way back!

---

### Method 3 — LoadLibrary/GetProcAddress Breakpoints
Best for: complex custom packers that do lots of runtime linking

**Steps:**

1. Set breakpoints on **LoadLibraryA**, **LoadLibraryW**, and **GetProcAddress**

2. Hit run — stub will hit these breakpoints each time it loads a DLL or resolves a function

3. Keep running through each hit — you're waiting for the **final** call to GetProcAddress

4. After the last GetProcAddress call, the stub is done loading everything it needs

5. The tail jump follows shortly after — step carefully from here to find OEP ✅

**How to know it's the final call:** after hitting run again, execution doesn't break on LoadLibrary/GetProcAddress anymore — it breaks somewhere else. That somewhere else is near the OEP!

---

## Recognizing the OEP

When you think you've found the OEP, look for:
- **Clean function prologue:** `PUSH EBP` / `MOV EBP, ESP`
- **Normal imports** visible — not just LoadLibrary/GetProcAddress
- **Boilerplate startup code** — calls to functions like `GetStartupInfoA`, `GetCommandLineA`
- Address in a **different section** than the unpacking stub

---

## Dumping with Scylla

Once paused at OEP in x32dbg:

1. Open **Scylla** plugin (in x32dbg plugins menu)

2. Confirm the OEP address is correct in Scylla

3. Click **IAT Autosearch** → finds the import address table

4. Click **Get Imports** → identifies all DLLs and functions used

5. Click **Dump** → saves unpacked malware from memory to disk

6. Click **Fix Dump** → repairs the import table so the dumped file works properly

7. Now you have a clean unpacked executable ready for static analysis! ✅

---

## Quick Summary Table

| Term | Definition |
|---|---|
| OEP | Real entry point of original malware before packing |
| Tail Jump | Final jump from unpacking stub → OEP, always cross-section |
| PUSHAD/POPAD | Save/restore all registers — bookends of the unpacking stub |
| Unpacking Stub | Small visible code that decrypts malware at runtime |
| Scylla | Tool to dump unpacked malware from memory at OEP |

---

## Connection to Other Topics

- **Lec02** — packed malware indicators (high entropy, few imports, VirtualSize >> SizeOfRawData)
- **Lec10 (x32dbg)** — all three methods use x32dbg breakpoints and stepping
- **Lec11** — runtime linking (LoadLibraryA/GetProcAddress) appears in Method 3
- **Lec01** — once dumped, analyze the unpacked file with normal static analysis tools!
