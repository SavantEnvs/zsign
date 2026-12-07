// libFuzzer harness for zsign's vendored jvalue library (src/common/json.{h,cpp}): the XML and binary
// plist readers zsign uses for Info.plist, entitlements and provisioning profiles, and the JSON reader,
// each followed by a write round-trip through the public API.
#include <stddef.h>
#include <stdint.h>
#include <string>
#include "json.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  std::string doc(reinterpret_cast<const char *>(data), size);

  jvalue plist;
  bool is_binary = false;
  if (plist.read_plist(doc, NULL, &is_binary)) {
    std::string out;
    plist.style_write_plist(out);
    plist.write_plist(out);
    std::string bout;
    plist.write_bplist(bout);
    jvalue again;
    again.read_plist(bout);
    plist.style_write();
  }

  jvalue json;
  if (json.read(doc)) {
    json.write();
    json.style_write_plist();
  }
  return 0;
}
