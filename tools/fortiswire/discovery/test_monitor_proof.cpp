// Offline adapter for the account-page integration test with disposable keys.
#define main monitor_entry_point
#include "monitor.cpp"
#undef main

int main(int argc, char** argv) {
  if (argc != 2 || std::string_view(argv[1]) != "192.0.2.91") return 1;
  std::cout << fw::monitorProof(argv[1]);
}
