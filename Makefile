CXX ?= g++
CPPFLAGS += -Isrc $(shell pkg-config --cflags openssl libcurl libzstd)
CXXFLAGS ?= -O3 -DNDEBUG
CXXFLAGS += -std=c++17 -Wall -Wextra -Wpedantic -pthread -D_FILE_OFFSET_BITS=64
LDLIBS += $(shell pkg-config --libs openssl libcurl libzstd) -pthread
SOURCES := src/main.cpp src/transport.cpp src/peer.cpp src/srp2.cpp src/srp4.cpp src/download.cpp src/strict_json.cpp src/kairo.cpp src/kairo_manifest.cpp src/kairo_http.cpp src/kairo_publish.cpp src/stream.cpp src/stream_cli.cpp
OBJECTS := $(SOURCES:src/%.cpp=build/%.o)
PREFIX ?= /usr/local

.PHONY: all test clean install sanitize
all: build/shardrush
build:
	mkdir -p build
build/%.o: src/%.cpp src/transport.hpp src/app.hpp | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -c $< -o $@
build/shardrush: $(OBJECTS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) $^ $(LDLIBS) -o $@
build/test_transport: tests/test_transport.cpp build/transport.o src/srp4_wire.hpp src/srp4.hpp src/verified_source.hpp | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(filter %.cpp %.o,$^) $(LDLIBS) -o $@
build/test_srp4_source: tests/test_srp4_source.cpp build/transport.o build/srp4.o | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $^ $(LDLIBS) -o $@
build/llama_srp4: examples/llama_srp4.cpp sdk/cpp/shardrush_stream.hpp | build
	@test -n "$(LLAMA_SOURCE)" -a -n "$(LLAMA_BUILD)" || (echo "Set LLAMA_SOURCE and LLAMA_BUILD to the pinned llama.cpp checkout and build" >&2; exit 1)
	$(CXX) -std=c++17 -O2 -Wall -Wextra -Isdk/cpp -I"$(LLAMA_SOURCE)/include" -I"$(LLAMA_SOURCE)/ggml/include" $< -L"$(LLAMA_BUILD)/bin" -Wl,-rpath,"$(LLAMA_BUILD)/bin" -lllama -lggml -lggml-base -pthread -o $@
build/srp4_io_guard.so: tests/srp4_io_guard.c | build
	$(CC) -shared -fPIC -O2 -Wall -Wextra $< -ldl -o $@
build/test_strict_json: tests/test_strict_json.cpp build/strict_json.o | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $^ -o $@
build/kairo_source_probe: tests/kairo_source_probe.cpp build/transport.o build/strict_json.o build/kairo.o build/kairo_manifest.o build/kairo_http.o build/kairo_publish.o | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $^ $(LDLIBS) -o $@
build/test_stream_source: tests/stream_source.cpp build/stream.o build/transport.o | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $^ $(LDLIBS) -o $@
test: build/shardrush build/test_transport build/test_srp4_source build/srp4_io_guard.so build/test_strict_json build/kairo_source_probe build/test_stream_source
	./build/test_transport
	./build/test_strict_json
	SHARDRUSH_BIN=$(CURDIR)/build/shardrush SHARDRUSH_BINARY=$(CURDIR)/build/shardrush python3 -m unittest discover -s tests -p 'test_*.py' -v
install: build/shardrush
	install -Dm755 build/shardrush $(DESTDIR)$(PREFIX)/bin/shardrush
sanitize:
	$(MAKE) clean
	$(MAKE) CXXFLAGS='-O1 -g -std=c++17 -Wall -Wextra -pthread -fsanitize=address,undefined -fno-omit-frame-pointer' LDFLAGS='-fsanitize=address,undefined' test
clean:
	rm -rf build
-include $(OBJECTS:.o=.d)
