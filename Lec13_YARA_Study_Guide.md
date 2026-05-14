# Lec13: YARA Rules — Study Guide

## What is YARA?
A pattern-matching engine for malware analysts. You write rules describing characteristics of a malware family — strings, byte sequences, PE structure — and YARA scans files and tells you which rules match.

**Note for the exam: no writing YARA syntax required — just interpretation!**

---

## Anatomy of a YARA Rule

```yara
import "pe"

rule RuleName {
    meta:
        description = "What this rule detects"
        author = "Your Name"
    strings:
        $s1 = "some_unique_string" ascii
        $s2 = "another_string" nocase wide
        $b1 = { 4D 5A 90 ?? 00 00 }
        $r1 = /192\.168\.[0-9]{1,3}/
    condition:
        pe.is_pe and
        all of them
}
```

---

## String Types

| Type | Syntax | What it matches |
|---|---|---|
| Text string | `" "` | Exact text in the file |
| Byte sequence | `{ }` | Raw bytes (`??` = wildcard, any byte) |
| Regular expression | `/ /` | Pattern matching |

---

## String Modifiers

| Modifier | What it does |
|---|---|
| `ascii` | Match ASCII encoding only |
| `wide` | Match UTF-16LE encoding (common in Windows malware) |
| `ascii wide` | Match either encoding |
| `nocase` | Case insensitive — `svchost.exe`, `SVCHOST.EXE`, `Svchost.Exe` all match |
| `fullword` | Must be bounded by non-alphanumeric characters — prevents partial matches |

---

## Condition Keywords

| Condition | Meaning |
|---|---|
| `all of them` | Every single string must be found |
| `any of them` | At least one string must be found |
| `all of ($s*)` | All strings whose names start with `$s` |
| `2 of ($s*)` | At least 2 strings whose names start with `$s` |
| `pe.is_pe` | File must be a valid PE executable |
| `$b1 at pe.entry_point` | Byte sequence must appear at the PE entry point |
| `#s1 > 3` | String `$s1` must appear more than 3 times |

---

## TP / FP / TN / FN

YARA just says **match** or **no match** — it's up to the analyst to judge whether that was correct!

**Step 1** — Is the file actually malicious or benign? (ground truth)

**Step 2** — Did YARA match it or not?

| File is... | YARA says... | Result |
|---|---|---|
| Malicious | Match | **TP (True Positive)** — correctly caught it ✅ |
| Malicious | No match | **FN (False Negative)** — missed it ❌ |
| Benign | No match | **TN (True Negative)** — correctly ignored it ✅ |
| Benign | Match | **FP (False Positive)** — wrongly flagged it ❌ |

**Memory trick:**
- **True/False** = whether YARA was correct
- **Positive/Negative** = what YARA said (match = positive, no match = negative)

---

## What Makes a Good YARA Rule?

Two goals in tension:

- **Sensitivity** — catches all (or most) samples of the target family → minimizes FN
- **Specificity** — generates no (or minimal) false positives on benign files → minimizes FP

A rule that's **too loose** → lots of FPs (flags benign files)

A rule that's **too strict** → lots of FNs (misses malware variants)

**Common causes of FNs:**
- Missing `wide` modifier — malware stores strings in UTF-16 but rule only checks ASCII
- Byte sequence too specific — variants have slightly different bytes
- Condition requires `all of them` but some variants are missing a string

**Common causes of FPs:**
- Strings too generic — appear in legitimate software too
- Missing `pe.is_pe` — could match non-PE files with the same strings
- Missing `fullword` — partial string matches trigger the rule

---

## Interpreting a Rule — Practice Example

```yara
import "pe"

rule SuspiciousInjector {
    meta:
        description = "Detects process injection behavior"
    strings:
        $s1 = "VirtualAllocEx" ascii
        $s2 = "WriteProcessMemory" ascii
        $s3 = "CreateRemoteThread" ascii
        $s4 = "svchost.exe" ascii nocase
    condition:
        pe.is_pe and
        all of ($s1, $s2, $s3) and
        $s4
}
```

**What does it detect?**
Files that are valid PEs AND contain all three direct injection API strings AND reference svchost.exe in any case → detects direct process injection targeting svchost.exe!

**Would it match clean notepad.exe?**
No → notepad doesn't have injection API strings → **TN** ✅

**What could cause a FN?**
If the malware stores strings as `wide` (UTF-16) — the rule only checks `ascii` so it would miss them!

**What could cause a FP?**
A legitimate remote administration tool that happens to use all three APIs and references svchost.exe → wrongly flagged as malicious!

---

## YARA Rule Writing Workflow (for context)

1. Collect samples from the target malware family
2. Extract strings common across all samples (`strings.exe` / FLOSS / PowerShell command)
3. Find strings that appear in the family but NOT in benign files
4. Look for unique byte patterns in key functions (Ghidra)
5. Write condition balancing sensitivity vs specificity
6. Test against both malicious samples AND benign files
7. Iterate until zero FPs and minimal FNs!

---

## Connection to HW8

- **BlackShades rule** — used `wide ascii` because VB6 malware stores strings in UTF-16. Missing `wide` caused zero matches initially → classic FN scenario!
- **GreenCat rule** — used a byte sequence from a unique encoding loop in Ghidra. Wildcarded one byte (`??`) to account for variants → balanced specificity vs sensitivity!
