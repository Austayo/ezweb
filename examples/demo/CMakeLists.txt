# ezweb demo: a made-up hardware shop that shows the framework's features in one small app.
cmake_minimum_required(VERSION 3.25)
project(ezweb_demo LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# The framework (two directories up), built as part of this project.
add_subdirectory(../.. ezweb)

file(GLOB_RECURSE DEMO_PAGES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/pages/*.csp")

add_executable(ezweb-demo src/main.c src/store.c src/web.c)
target_include_directories(ezweb-demo PRIVATE src)
target_link_libraries(ezweb-demo PRIVATE ez ez_flags)
ez_add_pages(ezweb-demo BASE pages REGISTER demo_pages_register PAGES ${DEMO_PAGES})

# Starts the demo and exercises every feature over HTTP.
enable_testing()
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  add_test(NAME smoke
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke.py
                   $<TARGET_FILE:ezweb-demo> ${CMAKE_CURRENT_SOURCE_DIR}/www)
  set_tests_properties(smoke PROPERTIES TIMEOUT 60)
endif()
