# ez_add_pages(<target> [BASE <dir>] [REGISTER <name>] PAGES <file.csp>...)
#
# Compiles .csp pages into one C file with ez_cspc and adds it to <target>. The generated file
# defines `int <name>(ez_app *app, void *ctx)` (default ez_pages_register), which adds every
# @page route; call it from your setup function. With BASE, pages are named by their path below
# that directory ("docs/intro" for BASE/docs/intro.csp), which is how @layout and @partial refer
# to them. Without it, by file name.
#
# When cross-compiling, ez_cspc has to run on the build machine: build it natively first and
# pass -DEZ_CSPC=/path/to/ez_cspc.
function(ez_add_pages target)
  cmake_parse_arguments(PARSE_ARGV 1 ARG "" "BASE;REGISTER" "PAGES")
  if(NOT ARG_PAGES)
    message(FATAL_ERROR "ez_add_pages(${target}): no PAGES given")
  endif()
  if(NOT ARG_REGISTER)
    set(ARG_REGISTER ez_pages_register)
  endif()

  set(pages)
  foreach(page IN LISTS ARG_PAGES)
    cmake_path(ABSOLUTE_PATH page BASE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" NORMALIZE
               OUTPUT_VARIABLE abs)
    list(APPEND pages "${abs}")
  endforeach()

  set(base_args)
  if(ARG_BASE)
    cmake_path(ABSOLUTE_PATH ARG_BASE BASE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" NORMALIZE
               OUTPUT_VARIABLE base)
    set(base_args --base "${base}")
  endif()

  if(EZ_CSPC)
    set(cspc "${EZ_CSPC}")
    set(cspc_dep)
  else()
    set(cspc "$<TARGET_FILE:ez_cspc>")
    set(cspc_dep ez_cspc)
  endif()

  set(out "${CMAKE_CURRENT_BINARY_DIR}/${target}_pages.c")
  add_custom_command(
    OUTPUT "${out}"
    COMMAND ${cspc} -o "${out}" ${base_args} --register ${ARG_REGISTER} ${pages}
    DEPENDS ${pages} ${cspc_dep}
    COMMENT "Compiling .csp pages for ${target}"
    VERBATIM)
  target_sources(${target} PRIVATE "${out}")
endfunction()
