# Host build of the portable SignedSense core, for tests and tools.
# Not used by ESP-IDF, which builds the component through ../CMakeLists.txt.
cmake_minimum_required(VERSION 3.16)
project(signedsense_host C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
option(SS_SANITIZE "Build with AddressSanitizer and UndefinedBehaviorSanitizer" ON)
option(SS_FUZZ "Build the libFuzzer target (needs clang)" OFF)

find_package(OpenSSL 3 REQUIRED COMPONENTS Crypto)

set(SS_CORE ../src/ss_record.c ../src/ss_sha256.c ../src/ss_logger.c)
set(SS_WARN -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wcast-qual
            -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef)

add_library(ss_core STATIC ${SS_CORE})
target_include_directories(ss_core PUBLIC ../include)
target_compile_options(ss_core PRIVATE ${SS_WARN})

add_library(ss_test_support STATIC openssl_signer.c mem_store.c)
target_include_directories(ss_test_support PUBLIC . ../include)
target_link_libraries(ss_test_support PUBLIC ss_core OpenSSL::Crypto)
target_compile_options(ss_test_support PRIVATE -Wall -Wextra -Werror)

if(SS_SANITIZE AND NOT SS_FUZZ)
  foreach(t ss_core ss_test_support)
    target_compile_options(${t} PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
    target_link_options(${t} PUBLIC -fsanitize=address,undefined)
  endforeach()
endif()

add_executable(ss_tests test_main.c)
target_link_libraries(ss_tests PRIVATE ss_test_support)
target_compile_options(ss_tests PRIVATE -Wall -Wextra -Werror)

add_executable(ss_gen_log gen_log.c)
target_link_libraries(ss_gen_log PRIVATE ss_test_support)
target_compile_options(ss_gen_log PRIVATE -Wall -Wextra -Werror)

enable_testing()
add_test(NAME core COMMAND ss_tests)

if(SS_FUZZ)
  add_executable(fuzz_decode fuzz_decode.c ${SS_CORE})
  target_include_directories(fuzz_decode PRIVATE ../include)
  target_compile_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address,undefined -g)
  target_link_options(fuzz_decode PRIVATE -fsanitize=fuzzer,address,undefined)
endif()
