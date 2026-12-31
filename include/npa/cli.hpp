#pragma once
#include <string>

namespace npa {

struct CliOptions {
    std::string input_path;
    std::string format = "text";   // text | json
    std::string protocol;
    std::string host;
    int port = -1;
    size_t top_n = 5;
    bool help = false;
};

// Returns false and sets `error` on an unknown flag or bad value.
bool parse_cli(int argc, char** argv, CliOptions& out, std::string& error);
std::string usage_text(const char* program);

}  // namespace npa
