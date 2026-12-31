#include "npa/cli.hpp"
#include "npa/detection.hpp"
#include "npa/flow.hpp"
#include "npa/parser.hpp"
#include "npa/report.hpp"
#include <iostream>

int main(int argc, char** argv) {
    npa::CliOptions options;
    std::string error;
    if (!npa::parse_cli(argc, argv, options, error)) {
        std::cerr << "error: " << error << "\n" << npa::usage_text(argv[0]);
        return 2;
    }
    if (options.help || options.input_path.empty()) {
        std::cout << npa::usage_text(argv[0]);
        return options.help ? 0 : 2;
    }

    npa::CaptureResult capture;
    if (!npa::parse_capture_file(options.input_path, capture, error)) {
        std::cerr << "error: " << error << "\n";
        return 1;
    }
    for (const std::string& line_error : capture.errors)
        std::cerr << "warning: skipped " << line_error << "\n";

    npa::Filter filter;
    filter.protocol = options.protocol;
    filter.host = options.host;
    filter.port = options.port;
    std::vector<npa::Packet> packets = npa::apply_filter(capture.packets, filter);

    auto flows = npa::build_flows(packets);
    auto stats = npa::protocol_statistics(packets);
    auto talkers = npa::top_talkers(packets, options.top_n);
    auto findings = npa::detect(packets);

    if (options.format == "json")
        std::cout << npa::render_json_report(packets, flows, stats, talkers, findings,
                                             options.top_n);
    else
        std::cout << npa::render_text_report(packets, flows, stats, talkers, findings,
                                             options.top_n);
    return 0;
}
