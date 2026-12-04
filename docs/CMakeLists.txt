# The ezweb documentation site: an ezweb app whose pages are .csp files.
cmake_minimum_required(VERSION 3.25)
project(ezweb_docs LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# The framework (the directory above), built as part of this project.
add_subdirectory(.. ezweb)

file(GLOB_RECURSE DOC_PAGES CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/pages/*.csp")

add_executable(ezweb-docs src/main.c src/site.c)
target_include_directories(ezweb-docs PRIVATE src)
target_link_libraries(ezweb-docs PRIVATE ez ez_flags)
ez_add_pages(ezweb-docs BASE pages REGISTER docs_pages_register PAGES ${DOC_PAGES})

# A smoke test: starts the site and requests every page.
enable_testing()
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
  add_test(NAME smoke
           COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/smoke.py
                   $<TARGET_FILE:ezweb-docs> ${CMAKE_CURRENT_SOURCE_DIR}/www)
  set_tests_properties(smoke PROPERTIES TIMEOUT 60)
endif()
