// Disable LeakSanitizer at build time (SPEC §6.2 item 15): zsign's main() leaks the ZMachO on every
// exit path, and leaks are not the bug class this fleet fuzzes for. ASan + UBSan stay fully active.
extern "C" int __lsan_is_turned_off() { return 1; }
