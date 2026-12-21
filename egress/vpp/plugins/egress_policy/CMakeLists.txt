add_vpp_plugin(egress_policy SOURCES policy.c)

# vppinfra can contain LLVM bitcode. Use its compiler, architecture and
# IPO configuration for the standalone test, keeping assertions enabled.
if(VPP_STATIC_EGRESS)
  add_executable(egress-policy-test EXCLUDE_FROM_ALL tests/policy_sessions.c)
  target_compile_options(egress-policy-test PRIVATE ${VPP_DEFAULT_MARCH_FLAGS}
                         -UNDEBUG -ffunction-sections -fdata-sections)
  target_link_options(egress-policy-test PRIVATE -Wl,--gc-sections)
  target_link_libraries(egress-policy-test PRIVATE vppinfra m dl pthread)
  set_target_properties(egress-policy-test PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}"
    INTERPROCEDURAL_OPTIMIZATION "${VPP_USE_LTO}")
endif()
