// Offline adapter for the account-page integration test with disposable keys.
#define main monitor_entry_point
#include "monitor.cpp"
#undef main

int main(int argc, char** argv) {
  if (argc != 2 || std::string_view(argv[1]) != "192.0.2.91") return 1;
  fw::check(fw::receipt("id","ok leases\n")=="id");
  fw::check(fw::receipt("id","ok leases 28\n")=="id:28");
  fw::check(fw::receipt("id","ok leases 0\n")=="id:0");
  fw::check(fw::receipt("id","ok leases 252\n")=="id:252");
  try { (void)fw::receipt("id","ok leases 253\n"); return 1; }
  catch (const std::runtime_error&) {}
  std::cout << fw::monitorProof(argv[1]);
}
