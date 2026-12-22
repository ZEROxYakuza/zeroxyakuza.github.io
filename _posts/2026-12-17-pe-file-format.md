---
title: A first look at the PE file format
description: Exploring the headers, sections, and metadata that describe a Windows
  executable.
tags:
- pe
- windows
- reverse-engineering
categories:
- Reverse Engineering
---

The Portable Executable (PE) format is used by common Windows executable files, including executables and dynamic-link libraries. It describes how an image is organized before and after the operating system maps it into memory.

## The headers

The DOS header contains an offset to the PE signature and headers. The COFF file header describes properties such as the target architecture and the number of sections. The optional header contains information needed to load executable images, including the entry point, image base, and data directories.

## Sections and alignment

Sections group related content, including code, read-only data, writable data, and resources. The location of a section within a file is not necessarily the same as its location in a mapped image. File alignment and section alignment help explain this difference.

## Reading an image

When inspecting an executable, begin by identifying its architecture and section layout. Then follow the data directories to understand information such as imports and exports. Keep file offsets, relative virtual addresses, and actual virtual addresses separate.
