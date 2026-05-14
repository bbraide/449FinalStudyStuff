# Lec14: Anti-Disassembly — Study Guide

## What is Anti-Disassembly?
Malware authors deliberately insert tricks into their code to confuse disassemblers like IDA/Ghidra into misreading instructions. The disassembler shows garbage — but the code runs perfectly fine at runtime.

**Key insight:** Disassemblers are static — they read bytes linearly and make assumptions. Malware exploits those assumptions!

**Important distinction:**
- **IDA/Ghidra (static)** → reads bytes linearly → vulnerable to these tricks ❌
- **x32dbg (dynamic)** → follows actual execution → immune to these tricks ✅

If IDA shows nonsense in a suspicious area, fire up x32dbg to see what actually runs!

---

## The Common Thread
All three techniques share the same goal:
- Insert **unreachable bytes** that the disassembler tries to interpret as real instructions
- This corrupts the disassembler's view of surrounding code
- Analyst sees garbage in IDA/Ghidra even though the code runs perfectly at runtime!

---

## Technique 1: Two Conditional Jumps with the Same Target

```asm
00401000   JZ  00401005      ; jump if ZF=1
00401002   JNZ 00401005      ; jump if ZF=0
00401004   DB  0xE8          ; ← garbage byte, NEVER reached
00401005   MOV EAX, 1        ; real code continues here
```

**At runtime:** ZF is either 0 or 1 — no third option! So one of the two jumps ALWAYS fires. `00401004` is never executed.

**The disassembler's problem:** doesn't know both jumps cover all cases, so it tries to decode the garbage byte at `00401004` as a real instruction — corrupting everything after it!

**Why not just use JMP?** A naked `JMP` over bytes screams "something's being hidden!" Two conditional jumps looks like normal branching logic at a glance — much less suspicious to a human analyst!

**One-liner:** JZ + JNZ = always jumps, functionally identical to JMP — but the disassembler doesn't know that!

---

## Technique 2: Constant Condition Jump

```asm
00401000   XOR EAX, EAX      ; EAX = 0, ZF always set to 1
00401002   JZ  00401007      ; ZF is ALWAYS 1 → jump ALWAYS taken
00401004   DB  0xFF          ; ← garbage byte, never reached
00401005   DB  0xE8          ; ← more garbage, never reached
00401007   MOV EBX, 1        ; real code continues here
```

**At runtime:** `XOR EAX, EAX` always produces 0, always sets ZF=1, so `JZ` always fires. Bytes at `00401004-00401006` are never executed.

**The disassembler's problem:** doesn't evaluate that the condition is always true — tries to decode the garbage bytes anyway!

**One-liner:** The jump condition is hardcoded to always be true, but the disassembler doesn't evaluate it!

---

## Technique 3: Impossible Disassembly (Jump into an Instruction)

The sneakiest technique — exploits the fact that x86 instructions are **variable length**!

```
Address  Bytes    Disassembler sees         Runtime sees
----------------------------------------------------------
00401000  EB 01   JMP 00401003              JMP 00401003
00401002  E8      Start of fake CALL...     ← NEVER REACHED
00401003  58      ...part of fake CALL?     POP EAX ← real instruction!
```

**What the disassembler sees:**
- `EB 01` → JMP ✅
- `E8` → "oh, E8 is the CALL opcode — 5 bytes long!" → greedily consumes `E8 58 XX XX XX` as one big fake CALL → **everything after is misaligned garbage!**

**What actually happens at runtime:**
- JMP fires → skips `00401002` entirely
- Lands at `00401003` → `58` = `POP EAX` → perfectly valid!
- Code continues normally

**Why "impossible"?** The bytes at `00401002` and `00401003` overlap — a byte can't be part of two different instructions in linear disassembly. The disassembler is forced to get one wrong, and malware engineers it so it always picks the wrong one!

**One-liner:** The disassembler thinks it's reading one long instruction, but the runtime executes two shorter ones with an unreachable garbage byte sandwiched in between!

**How to spot it:**
- Jumps landing into the middle of what IDA thinks is an instruction
- Disassembly suddenly looks like gibberish after a jump
- x32dbg shows completely different instructions than IDA at the same address — dead giveaway!

---

## Quick Comparison Table

| Technique | The trick | What gets confused |
|---|---|---|
| Two conditional jumps | JZ + JNZ = always jumps | Disassembler doesn't know it's unconditional |
| Constant condition | XOR + JZ = always jumps | Disassembler doesn't evaluate the condition |
| Jump into instruction | Jump to middle of fake long instruction | Disassembler misreads overlapping bytes |

---

## Connection to Other Topics
- **Lec08-09 (IDA/Ghidra)** — these are the tools being fooled by anti-disassembly
- **Lec10 (x32dbg)** — the solution! Dynamic analysis follows real execution and is immune
- General rule: if IDA shows nonsense, use x32dbg to see what actually runs
