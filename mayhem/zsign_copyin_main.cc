// Wrapper main for zsign's file-input targets (IPA sign+archive / info / ad-hoc sign / dylib
// inject+remove / entitlements / provision).
//
// zsign mmaps a Mach-O input READ-WRITE in every mode (ZMachO::OpenFile -> ZFile::MapFile(..., ro=false)),
// and the sign/inject modes rewrite it in place. Run directly on the fuzzer's input, that fails on a
// read-only input and mutates the test case. So this copies the input (the LAST argv entry) and any
// `-l <dylib>` operand (also mapped read-write) into a private directory from mkdtemp() under $TMPDIR
// (default /tmp), points argv at the copies and calls zsign's unmodified main(), built from
// src/zsign.cpp with -Dmain=zsign_original_main. Each run therefore sees only its own input bytes.
//
// Scratch hygiene. When signing needs more room, ZMachO::ReallocCodeSignSpace writes sibling files
// (<input>.archo.N, <input>.fato) padded out to a size taken from the input's load commands, i.e.
// up to ~4 GB. A run killed by the fuzzer's timeout or aborted by a sanitizer used to leave those
// (and the copy) behind, so over a few thousand executions the fuzzer's scratch disk filled up and
// every later input failed. Now:
//   - everything lives in the per-run directory, which is removed on return/exit() and from the
//     sanitizer death callback (ASan/UBSan reports);
//   - at start-up, directories left by runs whose process no longer exists (SIGKILLed on timeout)
//     and that have been idle for 5 minutes are removed;
//   - RLIMIT_FSIZE caps any single file this process writes at 64 MiB (SIGXFSZ ignored, so the
//     write fails with EFBIG and zsign reports the failure). Real inputs are far smaller.
#include <dirent.h>
#include <errno.h>
#include <ftw.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <string>
#include <vector>

int zsign_original_main(int argc, char *argv[]);
extern "C" void __sanitizer_set_death_callback(void (*)(void)) __attribute__((weak));

static const char kPrefix[] = "zsign-run-";
static char g_dir[4096];  // this run's private directory ("" until created / after removal)

static int rm_entry(const char *path, const struct stat *, int, struct FTW *) {
  remove(path);
  return 0;
}
static void rm_tree(const char *path) { nftw(path, rm_entry, 16, FTW_DEPTH | FTW_PHYS); }

static void remove_run_dir() {
  if (g_dir[0]) {
    rm_tree(g_dir);
    g_dir[0] = 0;
  }
}

static std::string scratch_root() {
  const char *tmpdir = getenv("TMPDIR");
  return tmpdir && *tmpdir ? tmpdir : "/tmp";
}

// Removes zsign-run-<pid>-XXXXXX directories left by runs killed with SIGKILL: <pid> is gone AND the
// directory has not been modified for kStaleSecs. The age test matters because the scratch dir can be
// shared by fuzzing workers in other pid namespaces, where kill(pid, 0) reports a LIVE run as ESRCH;
// deleting its directory mid-run (e.g. the extracted IPA it is about to sign) would make every input
// fail the same way. A run is bounded by the Mayhemfile timeout (10 s), far below kStaleSecs.
static const time_t kStaleSecs = 300;
static void sweep_stale(const std::string &root) {
  DIR *d = opendir(root.c_str());
  if (!d) return;
  time_t now = time(NULL);
  while (struct dirent *e = readdir(d)) {
    if (strncmp(e->d_name, kPrefix, sizeof(kPrefix) - 1) != 0) continue;
    long pid = strtol(e->d_name + sizeof(kPrefix) - 1, NULL, 10);
    if (pid <= 0 || pid == (long)getpid()) continue;
    if (kill((pid_t)pid, 0) == 0 || errno != ESRCH) continue;  // still alive (or not ours to judge)
    std::string path = root + "/" + e->d_name;
    struct stat st;
    if (lstat(path.c_str(), &st) != 0 || !S_ISDIR(st.st_mode) || now - st.st_mtime < kStaleSecs) continue;
    rm_tree(path.c_str());
  }
  closedir(d);
}

// Reads the whole file at `path` into `data`.
static bool read_all(const char *path, std::string &data) {
  FILE *in = fopen(path, "rb");
  if (!in) { perror(path); return false; }
  char chunk[65536];
  size_t n;
  while ((n = fread(chunk, 1, sizeof(chunk), in)) > 0) data.append(chunk, n);
  bool ok = !ferror(in);
  fclose(in);
  return ok;
}

// Writes `data` to <run dir>/<name> and returns the new path ("" on failure).
static std::string private_copy(const std::string &data, const char *name) {
  std::string dst = std::string(g_dir) + "/" + name;
  FILE *out = fopen(dst.c_str(), "wb");
  if (!out) { perror(dst.c_str()); return ""; }
  bool ok = fwrite(data.data(), 1, data.size(), out) == data.size();
  ok = (fclose(out) == 0) && ok;
  return ok ? dst : "";
}

int main(int argc, char *argv[]) {
  if (argc < 2) return zsign_original_main(argc, argv);

  // Read the fuzzed input (the last argument) FIRST, before any per-run state exists. A fuzzer that
  // forks or snapshots the process at the first open/read of its input file would otherwise share
  // one run directory between all executions: the first to finish removes it and every later one
  // fails before reaching zsign, so the fuzzer sees the same coverage for every input.
  std::string input;
  if (!read_all(argv[argc - 1], input)) return 2;

  std::string root = scratch_root();
  sweep_stale(root);
  std::string tmpl = root + "/" + kPrefix + std::to_string((long)getpid()) + "-XXXXXX";
  if (tmpl.size() >= sizeof(g_dir)) return 2;
  memcpy(g_dir, tmpl.c_str(), tmpl.size() + 1);
  if (!mkdtemp(g_dir)) { perror("mkdtemp"); g_dir[0] = 0; return 2; }
  atexit(remove_run_dir);
  if (__sanitizer_set_death_callback) __sanitizer_set_death_callback(remove_run_dir);

  signal(SIGXFSZ, SIG_IGN);
  struct rlimit fsz = {64u << 20, 64u << 20};
  setrlimit(RLIMIT_FSIZE, &fsz);

  // The fuzzed input is the last argument; a `-l <dylib>` operand is mapped read-write too
  // (zsign.cpp validates it with ZMachO::Init), so it gets a private copy as well.
  std::vector<int> slots;
  for (int i = 1; i < argc - 1; i++)
    if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--dylib") == 0) slots.push_back(++i);
  slots.push_back(argc - 1);
  std::vector<std::string> names;
  for (size_t k = 0; k < slots.size(); k++) {
    bool last = k + 1 == slots.size();
    std::string dylib;
    if (!last && !read_all(argv[slots[k]], dylib)) return 2;
    std::string c = private_copy(last ? input : dylib, last ? "input" : ("dylib" + std::to_string(k)).c_str());
    if (c.empty()) return 2;
    names.push_back(c);
  }
  for (size_t k = 0; k < slots.size(); k++) argv[slots[k]] = &names[k][0];

  // Keep zsign's own scratch inside the run directory too: `-t <run dir>` makes it extract an IPA
  // (zsign_folder_<ts>) and stage temporary output there instead of the hard-coded /tmp
  // (ZFile::GetTempFolder), and an `-o <file>` operand is redirected to <run dir>/<basename>.
  // zsign returns early on a failed Zip::Extract without removing the extracted folder, so without
  // this every malformed IPA would leave files behind.
  std::string outs;
  for (int i = 1; i < argc - 1; i++)
    if (strcmp(argv[i], "-o") == 0 || strcmp(argv[i], "--output") == 0) {
      const char *base = strrchr(argv[i + 1], '/');
      outs = std::string(g_dir) + "/" + (base ? base + 1 : argv[i + 1]);
      if (outs.back() == '/') outs += "out";
      argv[++i] = &outs[0];
    }
  std::vector<char *> args(argv, argv + argc);
  static char kTempOpt[] = "-t";
  args.insert(args.begin() + 1, g_dir);
  args.insert(args.begin() + 1, kTempOpt);
  args.push_back(NULL);

  int rc = zsign_original_main((int)args.size() - 1, args.data());
  remove_run_dir();
  return rc;
}
