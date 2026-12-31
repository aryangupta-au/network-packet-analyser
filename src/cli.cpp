#include "npa/cli.hpp"
#include <stdexcept>

namespace npa {

std::string usage_text(const char* program) {
    return std::string("Usage: ") + program + " [options] <capture.hex>\n"
        "\n"
        "Analyse a text capture of hex-encoded Ethernet frames\n"
        "(one packet per line: \"<timestamp_seconds> <hex>\").\n"
        "\n"
        "Options:\n"
        "  -i, --input <file>     capture file (or pass it positionally)\n"
        "  -f, --format <fmt>     text (default) or json\n"
        "      --protocol <name>  only tcp|udp|icmp|dns|http|tls|ipv4|ipv6\n"
        "      --host <ip>        only packets to/from this host\n"
        "      --port <n>         only packets to/from this port\n"
        "      --top <n>          flows/talkers to show (default 5)\n"
        "  -h, --help             show this help\n";
}

bool parse_cli(int argc, char** argv, CliOptions& out, std::string& error) {
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_value = [&](const std::string& flag, std::string& value) {
            if (i + 1 >= argc) { error = flag + " needs a value"; return false; }
            value = argv[++i];
            return true;
        };
        std::string value;
        if (arg == "-h" || arg == "--help") out.help = true;
        else if (arg == "-i" || arg == "--input") {
            if (!need_value(arg, value)) return false;
            out.input_path = value;
        } else if (arg == "-f" || arg == "--format") {
            if (!need_value(arg, value)) return false;
            if (value != "text" && value != "json") {
                error = "--format must be text or json";
                return false;
            }
            out.format = value;
        } else if (arg == "--protocol") {
            if (!need_value(arg, value)) return false;
            out.protocol = value;
        } else if (arg == "--host") {
            if (!need_value(arg, value)) return false;
            out.host = value;
        } else if (arg == "--port") {
            if (!need_value(arg, value)) return false;
            try {
                out.port = std::stoi(value);
                if (out.port < 0 || out.port > 65535) throw std::out_of_range("port");
            } catch (...) { error = "--port must be 0-65535"; return false; }
        } else if (arg == "--top") {
            if (!need_value(arg, value)) return false;
            try {
                long n = std::stol(value);
                if (n < 1) throw std::out_of_range("top");
                out.top_n = static_cast<size_t>(n);
            } catch (...) { error = "--top must be a positive number"; return false; }
        } else if (!arg.empty() && arg[0] == '-') {
            error = "unknown option: " + arg;
            return false;
        } else if (out.input_path.empty()) {
            out.input_path = arg;
        } else {
            error = "unexpected extra argument: " + arg;
            return false;
        }
    }
    return true;
}

}  // namespace npa
