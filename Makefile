CXX ?= g++
CPPFLAGS += -Isrc $(shell pkg-config --cflags openssl libcurl libzstd)
CXXFLAGS ?= -O3 -DNDEBUG
CXXFLAGS += -std=c++17 -Wall -Wextra -Wpedantic -pthread -D_FILE_OFFSET_BITS=64
LDLIBS += $(shell pkg-config --libs openssl libcurl libzstd) -pthread
SOURCES := src/main.cpp src/transport.cpp src/peer.cpp src/srp2.cpp src/download.cpp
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
build/test_transport: tests/test_transport.cpp build/transport.o | build
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $^ $(LDLIBS) -o $@
test: build/shardrush build/test_transport
	./build/test_transport
	SHARDRUSH_BIN=$(CURDIR)/build/shardrush SHARDRUSH_BINARY=$(CURDIR)/build/shardrush python3 -m unittest discover -s tests -p 'test_*.py' -v
install: build/shardrush
	install -Dm755 build/shardrush $(DESTDIR)$(PREFIX)/bin/shardrush
sanitize:
	$(MAKE) clean
	$(MAKE) CXXFLAGS='-O1 -g -std=c++17 -Wall -Wextra -pthread -fsanitize=address,undefined -fno-omit-frame-pointer' LDFLAGS='-fsanitize=address,undefined' test
clean:
	rm -rf build
-include $(OBJECTS:.o=.d)
