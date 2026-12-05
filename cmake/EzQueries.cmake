# ez_add_queries(<target> (SCHEMA <dir> | NO_CHECK) [NAME <name>] QUERIES <file.sql>...)
#
# Turns named SQL queries into typed C functions with ez_sqlc and adds them to <target>: a header
# <name>.h (default <target>_queries.h) to include, and its .c file. With SCHEMA, every query is
# prepared against an SQLite database built from the .sql files in <dir> (your migrations), so a
# mistake in a query fails the build. NO_CHECK skips that, for SQL meant for another database;
# then every column needs a "-- returns:" line. See tools/ez_sqlc.c for the query file format.
#
# ez_sqlc needs SQLite on the build machine (apt install libsqlite3-dev). When cross-compiling,
# build it natively first and pass -DEZ_SQLC=/path/to/ez_sqlc.
function(ez_add_queries target)
  cmake_parse_arguments(PARSE_ARGV 1 ARG "NO_CHECK" "SCHEMA;NAME" "QUERIES")
  if(NOT ARG_QUERIES)
    message(FATAL_ERROR "ez_add_queries(${target}): no QUERIES given")
  endif()
  if((ARG_SCHEMA AND ARG_NO_CHECK) OR (NOT ARG_SCHEMA AND NOT ARG_NO_CHECK))
    message(FATAL_ERROR "ez_add_queries(${target}): give either SCHEMA <dir> or NO_CHECK")
  endif()
  if(NOT ARG_NAME)
    set(ARG_NAME "${target}_queries")
  endif()

  set(queries)
  foreach(q IN LISTS ARG_QUERIES)
    cmake_path(ABSOLUTE_PATH q BASE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" NORMALIZE OUTPUT_VARIABLE abs)
    list(APPEND queries "${abs}")
  endforeach()

  set(check --no-check)
  set(schema_files)
  if(ARG_SCHEMA)
    cmake_path(ABSOLUTE_PATH ARG_SCHEMA BASE_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}" NORMALIZE
               OUTPUT_VARIABLE schema)
    file(GLOB schema_files CONFIGURE_DEPENDS "${schema}/*.sql")
    set(check --schema "${schema}")
  endif()

  if(EZ_SQLC)
    set(sqlc "${EZ_SQLC}")
    set(sqlc_dep)
  elseif(TARGET ez_sqlc)
    set(sqlc "$<TARGET_FILE:ez_sqlc>")
    set(sqlc_dep ez_sqlc)
  else()
    message(FATAL_ERROR "ez_add_queries(${target}) needs ez_sqlc, which is built when SQLite is "
                        "installed (apt install libsqlite3-dev), or pass -DEZ_SQLC=/path/to/ez_sqlc")
  endif()

  set(out_c "${CMAKE_CURRENT_BINARY_DIR}/${ARG_NAME}.c")
  set(out_h "${CMAKE_CURRENT_BINARY_DIR}/${ARG_NAME}.h")
  add_custom_command(
    OUTPUT "${out_c}" "${out_h}"
    COMMAND ${sqlc} ${check} --out-c "${out_c}" --out-h "${out_h}" ${queries}
    DEPENDS ${queries} ${schema_files} ${sqlc_dep}
    COMMENT "Generating typed queries for ${target}"
    VERBATIM)
  target_sources(${target} PRIVATE "${out_c}" "${out_h}")
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}")
endfunction()
