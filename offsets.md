# EPROCESS Offset Reference

Driver resolves `ActiveProcessLinks` offset at runtime via list traversal validation. This table is for reference and manual override only.

## Validation Method

```c
// Runtime auto-detection: scan 0x200–0x600 in System EPROCESS
// Accepts offset if:
//   1. Flink/Blink are valid kernel pointers
//   2. Flink->Blink == entry (list integrity)
//   3. Blink->Flink == entry (list integrity)
//   4. Traversal reaches 1–499 processes before wrapping
```

## Known Offsets — EPROCESS.ActiveProcessLinks

| Windows Version | Build | ActiveProcessLinks |
|-----------------|-------|--------------------|
| Windows 10 1507 | 10240 | 0x2E8 |
| Windows 10 1511 | 10586 | 0x2E8 |
| Windows 10 1607 | 14393 | 0x2E8 |
| Windows 10 1703 | 15063 | 0x2E8 |
| Windows 10 1709 | 16299 | 0x2E8 |
| Windows 10 1803 | 17134 | 0x2E8 |
| Windows 10 1809 | 17763 | 0x2E8 |
| Windows 10 1903 | 18362 | 0x2F0 |
| Windows 10 1909 | 18363 | 0x2F0 |
| Windows 10 2004 | 19041 | 0x448 |
| Windows 10 20H2 | 19042 | 0x448 |
| Windows 10 21H1 | 19043 | 0x448 |
| Windows 10 21H2 | 19044 | 0x448 |
| Windows 10 22H2 | 19045 | 0x448 |
| Windows 11 21H2 | 22000 | 0x448 |
| Windows 11 22H2 | 22621 | 0x448 |
| Windows 11 23H2 | 22631 | 0x448 |
| Windows 11 24H2 | 26100 | 0x448 |

## Notes

- Offsets sourced from public PDB symbols via `dt nt!_EPROCESS` in WinDbg
- Runtime resolver scans 0x200–0x600 in 8-byte steps — covers all known values
- If runtime resolution fails, driver loads but DKOM commands return `STATUS_UNSUCCESSFUL`
- Offset 0x448 has been stable since Windows 10 2004; unlikely to change without major restructuring
