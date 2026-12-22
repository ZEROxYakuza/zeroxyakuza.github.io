---
title: Understanding virtual memory in Windows
description: A practical introduction to virtual address spaces, memory pages, and
  the distinction between committed and reserved memory.
tags:
- memory
- windows
- fundamentals
featured: true
categories:
- Windows Internals
---

Virtual memory is one of the fundamental abstractions of a modern operating system. Before investigating a process, it helps to understand what its addresses actually mean.

## Virtual address spaces

Every user-mode process operates within a virtual address space. A virtual address does not directly identify a physical RAM location. The processor and operating system translate addresses through page tables, subject to access permissions.

This abstraction lets the operating system isolate processes from one another and manage memory independently of the physical arrangement of RAM.

## Reserve, commit, and protect

Windows distinguishes reserving a range of virtual addresses from committing memory to that range. Reservation sets aside an address range. Commitment establishes a guarantee that backing storage can be provided when required.

| State | Meaning |
| --- | --- |
| Free | Not reserved or committed |
| Reserved | Address range set aside |
| Committed | Storage backing guaranteed as needed |

Protection is a separate concept: it determines whether memory can be read, written, executed, or otherwise accessed.

## A small example

The following example allocates memory for local data, writes a value, reads it, and releases the allocation. It demonstrates the normal lifetime of a memory region inside the current process.

```c
#include <windows.h>
#include <stdio.h>

int main(void) {
    int *value = VirtualAlloc(
        NULL, sizeof(int),
        MEM_RESERVE | MEM_COMMIT,
        PAGE_READWRITE
    );

    if (value == NULL) {
        return 1;
    }

    *value = 42;
    printf("Value: %d\n", *value);

    if (!VirtualFree(value, 0, MEM_RELEASE)) {
        return 1;
    }

    return 0;
}
```

## Next steps

A useful next step is to examine how virtual memory regions appear in a debugger and compare the reported state, protection, and allocation base. Look at ordinary applications in a controlled environment and build a mental model of how a process uses memory.
