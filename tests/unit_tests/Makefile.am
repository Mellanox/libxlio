noinst_PROGRAMS = unit_tests

# google test shows some warnings that are suppressed
AM_CXXFLAGS = \
	-Wno-error=sign-compare \
	-Wno-error=missing-field-initializers \
	-g -O3 -std=c++14

AM_CPPFLAGS = \
	-DGTEST_LANG_CXX11=1 \
	-DGTEST_HAS_PTHREAD=1 \
	-DGTEST_USE_OWN_TR1_TUPLE=0 \
	-DGTEST_HAS_TR1_TUPLE=0 \
	-DGTEST_ENV_HAS_STD_TUPLE_=1 \
	-DGTEST_USES_SIMPLE_RE=0 \
	-DGTEST_HAS_COMBINE=0 \
	-DPTHREADS \
	\
	-DGTEST_DONT_DEFINE_ASSERT_GT=0 \
	-DGTEST_DONT_DEFINE_ASSERT_GE=0 \
	-DGTEST_DONT_DEFINE_ASSERT_LT=0 \
	-DGTEST_DONT_DEFINE_ASSERT_LE=0 \
	-DGTEST_DONT_DEFINE_ASSERT_NE=0 \
	-DGTEST_DONT_DEFINE_ASSERT_EQ=0 \
	-DGTEST_DONT_DEFINE_SUCCEED=0 \
	-DGTEST_DONT_DEFINE_FAIL=0 \
	-DGTEST_DONT_DEFINE_TEST=0 \
	\
	-DGTEST_HAS_STD_WSTRING=0 \
	-DGTEST_HAS_GLOBAL_STRING=0 \
	\
	-DGTEST_OS_WINDOWS=0 \
	-DGTEST_OS_LINUX_ANDROID=0 \
	-DGTEST_OS_CYGWIN=0 \
	-DGTEST_OS_SOLARIS=0 \
	-DGTEST_OS_SYMBIAN=0 \
	-DGTEST_OS_WINDOWS_MOBILE=0 \
	-DGTEST_OS_QNX=0 \
	-DGTEST_OS_MAC=0 \
	-DGTEST_OS_IOS=0 \
	-DGTEST_OS_ZOS



# lgtest
noinst_LTLIBRARIES = libgtest.la

libgtest_la_CPPFLAGS = \
	-I$(top_srcdir)/tests/gtest/googletest \
	-I$(top_srcdir)/tests/gtest/googletest/include \
	$(AM_CPPFLAGS)

libgtest_la_LDFLAGS = -pthread -static
libgtest_la_CXXFLAGS = \
	$(AM_CXXFLAGS)

EXTRA_DIST = \
	$(top_srcdir)/tests/gtest/googletest/include \
	$(top_srcdir)/tests/gtest/googletest/src \
	$(top_srcdir)/tests/gtest/googletest/README.md \
	$(top_srcdir)/tests/gtest/googletest/LICENSE

libgtest_la_SOURCES = \
	$(top_srcdir)/tests/gtest/googletest/src/gtest-all.cc \
	$(top_srcdir)/tests/gtest/googletest/src/gtest_main.cc

# unit_tests
unit_tests_LDADD = libgtest.la $(LIBJSON_LIBS) $(LIBNL_LIBS)

unit_tests_CPPFLAGS = \
	-DXLIO_STATIC_BUILD \
	-I$(top_srcdir)/ \
	-I$(top_builddir)/ \
	-I$(top_srcdir)/src \
	-I$(top_srcdir)/src/core \
	-I$(top_srcdir)/src/core/config \
	-I$(top_srcdir)/src/core/util \
	-I$(top_srcdir)/tests/gtest \
	-I$(top_srcdir)/tests/gtest/googletest/include \
	-DXLIO_TIME_DEBUG_COUNTERS=1 \
	$(AM_CPPFLAGS) \
	$(LIBJSON_CFLAGS) \
	$(LIBNL_CFLAGS)

unit_tests_LDFLAGS = -no-install
unit_tests_CXXFLAGS = \
	$(AM_CXXFLAGS)

# Tests
unit_tests_SOURCES = \
	main.cpp \
	config/vm_detection.cpp \
	config/config_registry.cpp \
	config/config_descriptor.cpp \
	config/inline_loader.cpp \
	config/json_loader.cpp \
	config/key_resolver.cpp \
	config/json_descriptor_provider.cpp \
	config/parameter_descriptor.cpp \
	config/schema_analyzer.cpp \
	config/sys_vars.cpp \
	dev/xlio_allocator_test.cpp \
	dev/xlio_heap_test.h \
	dev/xlio_heap_test.cpp \
	dev/xlio_allocator_heap_test.cpp \
	dev/buffer_pool_test.cpp \
	job_queue/job_queue_test.cpp \
	proto/mapping_test.cpp \
	proto/transparent_bind_plan_test.cpp \
	proto/transparent_bind_plan_cache_test.cpp \
	$(top_srcdir)/src/core/proto/transparent_bind_plan.cpp \
	$(top_srcdir)/src/core/proto/transparent_bind_plan_cache.cpp \
	$(top_srcdir)/src/core/netlink/transparent_bind_plan_discovery.cpp \
	$(top_srcdir)/src/core/netlink/transparent_bind_plan_ipt.c \
	$(top_srcdir)/src/core/netlink/transparent_bind_plan_legacy.cpp \
	$(top_srcdir)/src/core/netlink/transparent_bind_plan_nft.cpp \
	$(top_srcdir)/src/core/netlink/transparent_bind_plan_policy.cpp \
	proto/rule_table_test.cpp \
	worker_thread/worker_thread_test.cpp \
	tcp/tcp_in.cpp \
	tcp/tcp_output.cpp \
	tcp/tcp_rto.cpp \
	$(top_builddir)/src/core/util/vm_detection.cpp \
	$(top_builddir)/src/core/lwip/cc.c \
	$(top_builddir)/src/core/lwip/cc_lwip.c \
	$(top_builddir)/src/core/lwip/cc_none.c \
	$(top_builddir)/src/core/lwip/pbuf.c \
	$(top_builddir)/src/core/lwip/tcp.c \
	$(top_builddir)/src/core/lwip/tcp_in.c \
	$(top_builddir)/src/core/lwip/tcp_out.c \
	$(top_builddir)/src/core/lwip/tcp_rto.c \
	$(top_builddir)/src/core/proto/xlio_time.cpp \
	$(top_builddir)/src/core/proto/mapping.cpp \
	$(top_builddir)/src/core/proto/rule_table_mgr.cpp \
	$(top_builddir)/src/core/proto/rule_val.cpp \
	$(top_builddir)/src/core/proto/rule_entry.cpp \
	$(top_builddir)/src/core/proto/netlink_socket_mgr.cpp \
	$(top_builddir)/src/core/infra/subject_observer.cpp \
	$(top_builddir)/src/core/config/loaders/inline_loader.cpp \
	$(top_builddir)/src/core/config/loaders/json_loader.cpp \
	$(top_builddir)/src/core/config/loaders/key_resolver.cpp \
	$(top_builddir)/src/core/config/descriptor_providers/json_descriptor_provider.cpp \
	$(top_builddir)/src/core/config/descriptor_providers/schema_analyzer.cpp \
	$(top_builddir)/src/core/config/descriptors/parameter_descriptor.cpp \
	$(top_builddir)/src/core/config/descriptors/config_descriptor.cpp \
	$(top_builddir)/src/core/config/config_registry.cpp \
	$(top_builddir)/src/core/config/config_strings.cpp \
	$(top_builddir)/src/core/config/json_object_handle.cpp \
	$(top_builddir)/src/core/config/json_utils.cpp \
	$(top_builddir)/src/core/config/string_utils.cpp \
	$(top_builddir)/src/core/config/runtime_registry.cpp \
	$(top_builddir)/src/core/util/sys_vars.cpp \
	$(top_builddir)/src/core/util/sys_vars_configurator.cpp \
	$(top_builddir)/src/core/util/file_utils.cpp \
	$(top_builddir)/src/core/dev/xlio_allocator.cpp \
	$(top_builddir)/src/core/dev/xlio_heap.cpp \
	$(top_builddir)/src/core/dev/xlio_allocator_heap.cpp \
	$(top_builddir)/src/core/dev/buffer_pool.cpp \
	$(top_builddir)/src/core/util/hugepage_mgr.cpp \
	$(top_builddir)/src/vlogger/vlogger.cpp


unit_tests_DEPENDENCIES = \
	libgtest.la

