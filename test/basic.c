/*
   Kafel - basic policy tests
   -----------------------------------------

   Copyright 2018 Google LLC

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

     http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.

*/

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/unistd.h>
#include <stdlib.h>
#include <unistd.h>

#include <kafel.h>

#include "runner/harness.h"
#include "runner/interpreter.h"
#include "runner/runner.h"

static int empty(void* ctx, char* err) {
  ((void)ctx);
  ((void)err);
  return 0;
}

TEST_CASE(default_kill) {
  TEST_POLICY("POLICY a {} USE a DEFAULT KILL");
  TEST_POLICY_BLOCKS(empty, NULL);
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS(empty, NULL);
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC0(__NR_write));
}

TEST_CASE(actions) {
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit, read }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, STDIN_FILENO, 0, 0),
                             SYSCALL_EXECUTED_SPEC(0, 0));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_write, STDIN_FILENO, 0, 0));
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit },\n"
      "  KILL { read }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_read, STDIN_FILENO, 0, 0));
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit },\n"
      "  ERRNO(1) { read }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, STDIN_FILENO, 0, 0),
                             SYSCALL_ERRNO_SPEC(1));
  // TODO trace, trap
}

TEST_CASE(custom_syscalls) {
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit },\n"
      "  ERRNO(1) { SYSCALL[-1] }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC0(-1), SYSCALL_ERRNO_SPEC(1));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC0(4));
  TEST_POLICY(
      "#define SYS_CUSTOM -1\n"
      "POLICY a {\n"
      "  ALLOW { exit },\n"
      "  ERRNO(1) { SYS_CUSTOM }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC0(-1), SYSCALL_ERRNO_SPEC(1));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC0(4));
}

TEST_CASE(custom_args) {
  TEST_POLICY("ALLOW { read(f, buff, c) { f == 0 }, exit }");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 0, 0, 0),
                             SYSCALL_EXECUTED_SPEC(0, 0));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_read, 4, 0, 0));
  TEST_POLICY(
      "ALLOW { exit }\n"
      "ERRNO(1) { SYSCALL[-1](a, b, c) { a == 1 } }\n"
      "ERRNO(2) { SYSCALL[-1] }");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(-1, 1, 2, 3), SYSCALL_ERRNO_SPEC(1));
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(-1, 2, 3, 4), SYSCALL_ERRNO_SPEC(2));
}

TEST_CASE(arch_guard_basic) {
  TEST_POLICY(
      "DEFAULT KILL\n"
      "ALLOW { exit, read ON x86_64 }\n");
}

TEST_CASE(arch_guard_unknown_arch) {
  TEST_COMPILE_ERROR(
      "DEFAULT KILL\n"
      "ALLOW { exit, read ON madeup }\n");
}

TEST_CASE(arch_guard_duplicate_arch) {
  TEST_COMPILE_ERROR(
      "DEFAULT KILL\n"
      "ALLOW { exit, read ON { x86_64, x86_64 } }\n");
}

#if defined(AUDIT_ARCH_ARM) && defined(AUDIT_ARCH_X86_64)
TEST_CASE(arch_guard_multi_arch_compile) {
  const char* policy =
      "DEFAULT KILL\n"
      "ALLOW { exit, arm_fadvise64_64 ON arm, io_uring_setup ON x86_64 }\n";
  kafel_ctxt_t ctxt = kafel_ctxt_create();
  kafel_set_input_string(ctxt, policy);
  kafel_set_target_archs(ctxt,
                         KAFEL_TARGET_ARCH_ARM | KAFEL_TARGET_ARCH_X86_64);
  struct sock_fprog prog;
  int rv = kafel_compile(ctxt, &prog);
  if (rv != 0) {
    test_fail_with_message("Arch-guarded policy failed: %s",
                           kafel_error_msg(ctxt));
    test_failed(__LINE__, __FILE__);
    kafel_ctxt_destroy(&ctxt);
    return;
  }
  free(prog.filter);
  kafel_ctxt_destroy(&ctxt);
}
#endif

TEST_CASE(rules_order) {
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit, read },\n"
      "  DENY { read, write }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, STDIN_FILENO, 0, 0),
                             SYSCALL_EXECUTED_SPEC(0, 0));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_write, STDIN_FILENO, 0, 0));
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit, read { fd == 0 && count == 0 } },\n"
      "  ERRNO(1) { read { count == 0 } }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 0, 0, 0),
                             SYSCALL_EXECUTED_SPEC(0, 0));
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 5, 0, 0),
                             SYSCALL_ERRNO_SPEC(1));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_read, 5, 0, 1));
}

TEST_CASE(bitwise_operations) {
  TEST_POLICY(
      "POLICY a { \n"
      "  ALLOW { exit, read { count | 8 | fd == 8 } }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 0, 0, 0),
                             SYSCALL_EXECUTED_SPEC(0, 0));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_read, 5, 0, 0));

  // Test literals
  TEST_POLICY(
      "POLICY a { \n"
      "  ALLOW { exit },\n"
      "  ERRNO(1) { read { count == 1|2|4 } }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 5, 0, 7),
                             SYSCALL_ERRNO_SPEC(1));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_read, 5, 0, 0));

  // Order of operations
  char dummy = 'a';
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW { exit, read { buf | buf & count == buf } }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(
      SYSCALL_SPEC3(__NR_read, STDIN_FILENO, (long)&dummy, 0),
      SYSCALL_EXECUTED_SPEC(0, 0));

  // Test stack
  TEST_POLICY(
      "POLICY a {\n"
      "  ALLOW {\n"
      "    exit,\n"
      "    read {\n"
      "      (count | 2) & (fd | 3) == 2\n"
      "    }\n"
      "  }\n"
      "} USE a DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 0, 0, 0),
                             SYSCALL_EXECUTED_SPEC(0, 0));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_read, 0, 0, 1));
}

#ifndef __i386__
TEST_CASE(32bit_args) {
  // fcntl should be defined for all archs
  // and fd should be 32-bit argument
  TEST_POLICY("ALLOW { fcntl { fd == 0x1234 }, exit } DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_fcntl, 0x000001234, F_GETFD, 0),
                             SYSCALL_EXECUTED_SPEC(-1, EBADF));
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_fcntl, 0x100001234, F_GETFD, 0),
                             SYSCALL_EXECUTED_SPEC(-1, EBADF));
  TEST_POLICY_BLOCKS_SYSCALL(
      SYSCALL_SPEC3(__NR_fcntl, 0x000001235, F_GETFD, 0));
  TEST_POLICY_BLOCKS_SYSCALL(
      SYSCALL_SPEC3(__NR_fcntl, 0x100001235, F_GETFD, 0));
  // Even though fd is 32-bit a compare with 64-bit const should check whole arg
  TEST_POLICY("ALLOW { fcntl { fd == 0x100001234 }, exit } DEFAULT KILL");
  TEST_POLICY_BLOCKS_SYSCALL(
      SYSCALL_SPEC3(__NR_fcntl, 0x000001234, F_GETFD, 0));
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_fcntl, 0x100001234, F_GETFD, 0),
                             SYSCALL_EXECUTED_SPEC(-1, EBADF));
  TEST_POLICY_BLOCKS_SYSCALL(
      SYSCALL_SPEC3(__NR_fcntl, 0x000001235, F_GETFD, 0));
  TEST_POLICY_BLOCKS_SYSCALL(
      SYSCALL_SPEC3(__NR_fcntl, 0x100001235, F_GETFD, 0));
}
#endif

TEST_CASE(long_constants_eq) {
  TEST_POLICY("ALLOW { fcntl { 0x100001234 == 0x1234 }, exit } DEFAULT KILL");
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_fcntl, 0, F_GETFD, 0));
}

TEST_CASE(duplicate_action_after_conditional) {
  TEST_POLICY(
      "ALLOW { read { fd == 1 }, exit }\n"
      "ALLOW { read }\n"
      "ALLOW { read }");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 0, 0, 0),
                             SYSCALL_EXECUTED_SPEC(0, 0));
}

TEST_CASE(logic_negation) {
  TEST_POLICY(
      "ALLOW { exit },\n"
      "ERRNO(1) { read { !(fd == 5 && count == 0) } }\n"
      "DEFAULT KILL");
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 0, 0, 0),
                             SYSCALL_ERRNO_SPEC(1));
  TEST_POLICY_ALLOWS_SYSCALL(SYSCALL_SPEC3(__NR_read, 4, 0, 0),
                             SYSCALL_ERRNO_SPEC(1));
  TEST_POLICY_BLOCKS_SYSCALL(SYSCALL_SPEC3(__NR_read, 5, 0, 0));
}

// Compiles the policy for the given architecture and checks what the filter
// returns for a syscall. The filter is interpreted, so this works for
// architectures other than the one the tests run on.
static void check_filter_result(uint32_t target_arch, const char* policy,
                                struct seccomp_data data, uint32_t expected) {
  kafel_ctxt_t ctxt = kafel_ctxt_create();
  kafel_set_input_string(ctxt, policy);
  kafel_set_target_archs(ctxt, target_arch);
  struct sock_fprog prog;
  if (kafel_compile(ctxt, &prog) != 0) {
    test_fail_with_message("Compilation of `%s' failed: %s", policy,
                           kafel_error_msg(ctxt));
    test_failed(__LINE__, __FILE__);
    kafel_ctxt_destroy(&ctxt);
    return;
  }
  interpreter_ctxt_t interpreter = {0};
  if (!interpreter_run(&interpreter, &prog, &data) ||
      interpreter.result != expected) {
    test_fail_with_message("`%s': syscall %d: got %#x, expected %#x", policy,
                           data.nr, interpreter.result, expected);
    test_failed(__LINE__, __FILE__);
  }
  free(prog.filter);
  kafel_ctxt_destroy(&ctxt);
}

#ifdef AUDIT_ARCH_MIPS64
TEST_CASE(mips64_syscall_numbers) {
  static const struct {
    const char* policy;
    int nr;
  } cases[] = {
      {"KILL { munmap } DEFAULT ALLOW", 5011},
      {"KILL { getpid } DEFAULT ALLOW", 5038},
      {"KILL { setsockopt } DEFAULT ALLOW", 5053},
      {"KILL { perf_event_open } DEFAULT ALLOW", 5292},
      {"KILL { seccomp } DEFAULT ALLOW", 5312},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    check_filter_result(
        KAFEL_TARGET_ARCH_MIPS64, cases[i].policy,
        (struct seccomp_data){.nr = cases[i].nr, .arch = AUDIT_ARCH_MIPS64},
        SECCOMP_RET_KILL);
  }
}
#endif

#ifdef AUDIT_ARCH_MIPS
TEST_CASE(mips_syscall_numbers) {
  static const struct {
    const char* policy;
    int nr;
  } cases[] = {
      {"KILL { syscall } DEFAULT ALLOW", 4000},
      {"KILL { fork } DEFAULT ALLOW", 4002},
      {"KILL { getpid } DEFAULT ALLOW", 4020},
      {"KILL { rt_sigreturn } DEFAULT ALLOW", 4193},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    check_filter_result(
        KAFEL_TARGET_ARCH_MIPS, cases[i].policy,
        (struct seccomp_data){.nr = cases[i].nr, .arch = AUDIT_ARCH_MIPS},
        SECCOMP_RET_KILL);
  }
}
#endif
