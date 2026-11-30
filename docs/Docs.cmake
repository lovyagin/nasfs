find_package(Doxygen 1.18.0 EXACT REQUIRED)
find_package(Python3 3.8 REQUIRED COMPONENTS Interpreter)

option(NASFS_DOCS_GRAPHVIZ "Generate extra Doxygen graphs with Graphviz" OFF)
set(NASFS_DOXYGEN_HAVE_DOT NO)
if(NASFS_DOCS_GRAPHVIZ)
  find_program(NASFS_DOT_EXECUTABLE dot)
  if(NOT NASFS_DOT_EXECUTABLE)
    message(FATAL_ERROR "NASFS_DOCS_GRAPHVIZ requires Graphviz dot")
  endif()
  get_filename_component(NASFS_DOXYGEN_DOT_PATH "${NASFS_DOT_EXECUTABLE}" DIRECTORY)
  set(NASFS_DOXYGEN_HAVE_DOT YES)
endif()

get_filename_component(docs_source "${CMAKE_CURRENT_SOURCE_DIR}" REALPATH)
set(docs_output "${CMAKE_CURRENT_BINARY_DIR}/docs")
set(docs_html "${docs_output}/html")
configure_file(docs/Doxyfile.in "${docs_output}/Doxyfile" @ONLY)

add_custom_target(docs
  COMMAND "${CMAKE_COMMAND}" -E remove_directory "${docs_html}"
  COMMAND "${DOXYGEN_EXECUTABLE}" "${docs_output}/Doxyfile"
  COMMAND "${CMAKE_COMMAND}" -E make_directory "${docs_html}/docs/assets"
  COMMAND "${CMAKE_COMMAND}" -E copy docs/assets/nasfs-mark.svg
          "${docs_html}/docs/assets/nasfs-mark.svg"
  COMMAND "${Python3_EXECUTABLE}" docs/check-html.py "${docs_html}"
  WORKING_DIRECTORY "${docs_source}"
  COMMENT "Generate and check NASFS documentation"
  VERBATIM
)
