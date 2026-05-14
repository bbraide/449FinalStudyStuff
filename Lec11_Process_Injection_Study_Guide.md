# Lec11: Process Injection — Study Guide

## Core Concepts

### What is Process Injection?
Malware injects code into **another legitimate process** to hide its activity. Instead of running as suspicious `malware.exe`, the malicious code runs inside trusted processes like `explorer.exe` or `svchost.exe` — making it much harder to detect.

---

### Process vs Thread
- **Process** — the running program itself. Has its own memory space and resources. Think of it as the house.
- **Thread** — the worker executing code inside the process. A process can have many threads. Think of threads as people working inside the house.
- Without a thread, code never executes — threads are what actually run instructions!

---

### Prerequisites for Process Injection
Before any injection can happen, malware needs two things:

**1. A handle to the target process**
- A **handle** is like a key — it grants access to a specific resource
- **PID (Process ID)** — every running process has a unique number identifier
- Malware finds the target PID by scanning running processes, then calls `OpenProcess(PID)` to get a handle
- Windows API functions starting with "Open" typically return handles

**2. SeDebugPrivilege**
- A special Windows permission that allows interacting with processes you don't own
- Without it, `OpenProcess` will fail on protected system processes
- Legitimate tools like x32dbg also need it — that's why debuggers ask for elevated permissions
- Don't need to know the specific API calls to acquire it, just why malware needs it!

**How SeDebugPrivilege actually works:**
Every process runs with a **token** — like an ID badge listing what privileges it has. SeDebugPrivilege is just one privilege that can be quietly added to that badge via API calls. No popup, no user interaction — Windows just silently updates the process's privilege list.

- **Without SDP:** `OpenProcess` on a protected system process → fails, returns NULL
- **With SDP:** `OpenProcess` on any process → succeeds, returns valid handle

**SeDebugPrivilege vs UAC (common confusion):**

| | UAC Prompt | SeDebugPrivilege |
|---|---|---|
| What it is | User-facing popup | A silent Windows privilege |
| User sees it? | Yes — click yes/no | No — happens invisibly |
| Purpose | Confirm admin actions | Allow access to other processes |
| Malware abuses it? | Tries to bypass/trick user | Quietly acquires it via API calls |

UAC is the visible security gate. SeDebugPrivilege is a behind-the-scenes permission token — which is exactly why malware loves it!

---

### Finding the Target Process
Malware scans all running processes to find its target:

```c
snapshot = CreateToolhelp32Snapshot();  // freeze list of all running processes
entry = Process32First(snapshot);        // get first entry
while (entry != NULL) {
    if (entry.name == "explorer.exe")    // found target!
        target_pid = entry.PID;          // grab its PID
    entry = Process32Next(snapshot);     // keep scanning
}
handle = OpenProcess(target_pid);        // get the key
```

| Function | Purpose |
|---|---|
| `CreateToolhelp32Snapshot` | Takes a frozen snapshot of all running processes |
| `Process32First` | Gets the first process from the snapshot |
| `Process32Next` | Iterates through remaining processes one by one |
| `OpenProcess` | Returns a handle to the target process |

---

## The Three Injection Types

### Shared Steps (both DLL and Direct Injection)
Both start the same way — the difference is *what* gets written:

| Step | API Call | Purpose |
|---|---|---|
| 1 | `VirtualAllocEx` | Carve out memory space inside the target process |
| 2 | `WriteProcessMemory` | Write something into that carved space |
| 3 | `CreateRemoteThread` | Execute code inside the target process |

---

### 1. DLL Injection

**What gets written:** The file path of the malicious DLL (e.g. `"evil.dll"`)

**Full flow:**

Malware

→ Find target (explorer.exe) + get PID

→ OpenProcess(PID) → get handle

→ VirtualAllocEx → carve space in explorer.exe

→ WriteProcessMemory → write **"evil.dll" path string** into that space

→ CreateRemoteThread(LoadLibraryA, "evil.dll") → force explorer.exe to load the DLL

→ Windows loads evil.dll into explorer.exe's memory

→ **DLLMain fires automatically!** 💥

**The clever trick:** `CreateRemoteThread` points at the *legitimate* `LoadLibraryA` function, not malicious code. Makes it harder to detect!

**Unique API calls:** `LoadLibraryA`, `CreateRemoteThread`

---

### 2. Direct Injection

**What gets written:** Raw shellcode bytes directly

**Full flow:**

Malware

→ Find target (explorer.exe) + get PID

→ OpenProcess(PID) → get handle

→ VirtualAllocEx (PAGE_EXECUTE_READWRITE) → carve executable space

→ WriteProcessMemory → write **raw shellcode bytes** into that space

→ **CreateRemoteThread → points directly at the shellcode** 💥

**Unique API calls:** `VirtualAllocEx`, `WriteProcessMemory`, `CreateRemoteThread` pointing at shellcode

---

### 3. Process Replacement (Hollowing)

**Completely different approach** — no carving into an existing running process:

**Full flow:**

Malware

→ Spawn a legitimate process (e.g. svchost.exe) in **SUSPENDED state**

→ ZwUnmapViewOfSection → **hollow out** (remove) the legitimate code from memory

→ WriteProcessMemory → write malicious code into the now-empty space

→ ResumeThread → resume the process, which now runs malware! 💥

**From outside:** Task Manager still shows `svchost.exe` — looks completely innocent!

**Unique API call:** `ZwUnmapViewOfSection` — basically a dead giveaway for hollowing!

---

### Quick Comparison Table

| | DLL Injection | Direct Injection | Process Hollowing |
|---|---|---|---|
| What's written | DLL path string | Raw shellcode | Malicious code |
| Target state | Already running | Already running | **Spawned suspended** |
| Execution trigger | **DLLMain auto-fires** | CreateRemoteThread → shellcode | **ResumeThread** |
| Dead giveaway API | `LoadLibraryA` as thread entry | `VirtualAllocEx` + `WriteProcessMemory` | **`ZwUnmapViewOfSection`** |

---

## DLL Exports + DLLMain

- A **DLL export** is a function inside a DLL that's accessible to other programs
- **DLLMain** is a special export that Windows calls **automatically** whenever a DLL is loaded or unloaded from a process
- This is why DLL injection works — forcing a process to load your DLL means DLLMain runs automatically, no extra execution step needed!

---

## Why LoadLibraryA is Always Available

`LoadLibraryA` lives inside `kernel32.dll`, which Windows loads into **every single process automatically** at startup. It's always there!

Additionally, `kernel32.dll` loads at the **same address in every process** on the same system. So malware can grab `LoadLibraryA`'s address from its own process and use it in `CreateRemoteThread` targeting another process — it'll be valid there too!

---

## Key API Summary

| API | Type | What it does |
|---|---|---|
| `VirtualAllocEx` | Memory | Allocates memory in another process |
| `WriteProcessMemory` | Memory | Writes data into another process's memory |
| `CreateRemoteThread` | Execution | Creates a thread in another process |
| `LoadLibraryA` | DLL | Loads a DLL into a process |
| `ZwUnmapViewOfSection` | Memory | Removes mapped memory (hollowing) |
| `OpenProcess` | Handle | Gets a handle to a target process |
| `CreateToolhelp32Snapshot` | Recon | Snapshots all running processes |
| `Process32First/Next` | Recon | Iterates through process snapshot |
