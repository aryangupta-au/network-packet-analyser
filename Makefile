CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -Wpedantic -O2 -Iinclude

LIB_SOURCES := src/types.cpp src/parser.cpp src/protocols.cpp src/flow.cpp \
               src/detection.cpp src/report.cpp src/cli.cpp
LIB_OBJECTS := $(patsubst src/%.cpp,build/%.o,$(LIB_SOURCES))

.PHONY: all build test demo clean

all: build

build: build/packet-analyser

build/packet-analyser: $(LIB_OBJECTS) build/main.o
	$(CXX) $(CXXFLAGS) $^ -o $@

build/%.o: src/%.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) -c $< -o $@

build/test-runner: $(LIB_OBJECTS) tests/test_main.cpp
	@mkdir -p build
	$(CXX) $(CXXFLAGS) $^ -o $@

test: build/test-runner
	./build/test-runner

demo: build
	./build/packet-analyser sample-data/mixed-traffic.hex

clean:
	rm -rf build
