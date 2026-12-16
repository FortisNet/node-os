// Only linked into tests as a separate executable in place of SSH.
#include <fstream>
#include <iostream>
int main() {
  std::string line;
  if (!std::getline(std::cin, line)) return 1;
  std::ofstream("gateway.log", std::ios::app) << line << '\n';
  if (std::ifstream("offline").good()) return 1;
  std::cout << "ok " << line << '\n';
}
