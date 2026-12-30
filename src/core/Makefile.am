noinst_LTLIBRARIES = \
	libconfig_parser.la

AM_LFLAGS = -Plibxlio_yy
AM_YFLAGS = -plibxlio_yy -d
LEX_OUTPUT_ROOT=lex.libxlio_yy

# consider config_scanner.c, config_parser.c, config_parser.h as source (and not
# as built) because we don't want it to be created by old version of flex/yacc
# on some machines that will generate gcc warmings.
# in case you change the *.l or *.y in the future - than change the commenting in the following 3 lines
#
#BUILT_SOURCES += config_scanner.c config_parser.h config_parser.c
#libconfig_parser_la_SOURCES += util/config_scanner.l util/config_parser.y
libconfig_parser_la_SOURCES = $(top_builddir)/third_party/legacy_config_parser/config_scanner.c $(top_builddir)/third_party/legacy_config_parser/config_parser.c


SUBDIRS = infra netlink

EXTRA_DIST = \
	config/descriptor_providers/xlio_config_schema.json \
	config/descriptor_providers/libxlio_config.json \
	util/libxlio.conf

sysconf_DATA = config/descriptor_providers/xlio_config_schema.json config/descriptor_providers/libxlio_config.json util/libxlio.conf
otherincludedir = $(includedir)/mellanox
otherinclude_HEADERS = \
	xlio.h \
	xlio_extra.h \
	xlio_types.h

install-exec-hook:
	rm -f $(DESTDIR)$(libdir)/libxlio.la
	rm -f $(DESTDIR)$(bindir)/state_machine_test
	rm -f $(DESTDIR)$(bindir)/vlogger_test


uninstall-hook:
	rm -f $(DESTDIR)$(libdir)/libxlio.so*
	rm -f $(DESTDIR)$(libdir)/libxlio.a

lib_LTLIBRARIES = libxlio.la

AM_CPPFLAGS := \
	-I$(top_srcdir)/src -I$(top_builddir)/src/core/config/descriptor_providers ${LIBNL_CFLAGS} ${LIBJSON_CFLAGS}

# Files generated during configure should be cleaned during distclean
DISTCLEANFILES = config/descriptor_providers/xlio_config_schema.h

libxlio_la_CFLAGS = $(XLIO_STATIC_BUILD) $(XLIO_LTO) $(XLIO_PROFILE)
libxlio_la_CXXFLAGS = $(XLIO_STATIC_BUILD) $(XLIO_LTO) $(XLIO_PROFILE)

libxlio_la_LDFLAGS := $(XLIO_LTO) $(XLIO_PROFILE) -Wl,--exclude-libs,libdpcp.a -no-undefined \
	-version-number @PRJ_LIBRARY_MAJOR@:@PRJ_LIBRARY_MINOR@:@PRJ_LIBRARY_REVISION@

libxlio_la_LIBADD = \
	-lrt -ldl -lpthread $(LIBNL_LIBS) $(VERBS_LIBS) $(DPCP_LIBS) $(XLIO_GCOV) $(LIBJSON_LIBS) \
	$(top_builddir)/src/utils/libutils.la \
	$(top_builddir)/src/vlogger/libvlogger.la \
	$(top_builddir)/src/state_machine/libstate_machine.la \
	$(top_builddir)/src/stats/libstats.la \
	$(top_builddir)/src/core/netlink/libnetlink.la \
	$(top_builddir)/src/core/infra/libinfra.la \
	libconfig_parser.la

dist_noinst_DATA = config/descriptor_providers/xlio_config_schema.json

libxlio_la_SOURCES := \
	dev/xlio_allocator.cpp \
	dev/xlio_registrator.cpp \
	dev/xlio_allocator_hw.cpp \
	dev/xlio_heap.cpp \
	dev/xlio_allocator_heap.cpp \
	dev/buffer_pool.cpp \
	dev/cq_mgr_rx.cpp \
	dev/cq_mgr_rx_regrq.cpp \
	dev/cq_mgr_rx_strq.cpp \
	dev/cq_mgr_tx.cpp \
	dev/dm_mgr.cpp \
	dev/hw_queue_tx.cpp \
	dev/hw_queue_rx.cpp \
	dev/gro_mgr.cpp \
	dev/l4_wire_port_claims.h \
	dev/l4_wire_port_claims.cpp \
	dev/l4_rx_steering.h \
	dev/l4_rx_device_selection.h \
	dev/l4_rx_device_selection.cpp \
	dev/tcp_syn_admission.cpp \
	dev/tcp_syn_admission.h \
	dev/tcp_rx_log.h \
	dev/rfs_tcp_conn_gro.cpp \
	dev/rfs_tcp_conn_gro.h \
	dev/rfs_uc_tcp_gro.cpp \
	dev/rfs_uc_tcp_gro.h \
	dev/rfs_tcp_shared.cpp \
	dev/rfs_tcp_shared.h \
	dev/rfs.cpp \
	dev/rfs_uc.cpp \
	dev/rfs_mc.cpp \
	dev/rfs_rule.cpp \
	dev/time_converter.cpp \
	dev/time_converter_ptp.cpp \
	dev/time_converter_rtc.cpp \
	dev/time_converter_ib_ctx.cpp \
	dev/ib_ctx_handler.cpp \
	dev/ib_ctx_handler_collection.cpp \
	dev/net_device_val.cpp \
	dev/net_device_entry.cpp \
	dev/net_device_table_mgr.cpp \
	dev/wqe_send_handler.cpp \
	dev/src_addr_selector.cpp \
	dev/ring.cpp \
	dev/ring_bond.cpp \
	dev/ring_slave.cpp \
	dev/ring_simple.cpp \
	dev/ring_allocation_logic.cpp \
	\
	event/delta_timer.cpp \
	event/event_handler_manager.cpp \
	event/event_handler_manager_local.cpp \
	event/poll_group.cpp \
	event/vlogger_timer_handler.cpp \
	event/netlink_event.cpp \
	event/worker_thread.cpp \
	event/worker_thread_manager.cpp \
	event/entity_context.cpp \
	event/entity_context_manager.cpp \
	\
	ib/base/verbs_extra.cpp \
	ib/mlx5/ib_mlx5.cpp \
	ib/mlx5/ib_mlx5_dv.cpp \
	\
	iomux/epfd_info.cpp \
	iomux/epoll_wait_call.cpp \
	iomux/io_mux_call.cpp \
	iomux/poll_call.cpp \
	iomux/select_call.cpp \
	\
	lwip/pbuf.c \
	lwip/tcp.c \
	lwip/tcp_in.c \
	lwip/tcp_out.c \
	lwip/tcp_rto.c \
	lwip/cc.c \
	lwip/cc_lwip.c \
	lwip/cc_none.c \
	\
	proto/transparent_bind_plan.cpp \
	proto/transparent_bind_plan_cache.cpp \
	proto/transparent_bind_plan_runtime.cpp \
	proto/transparent_bind_plan_cache.h \
	proto/transparent_bind_plan.h \
	proto/ip_frag.cpp \
	proto/flow_tuple.cpp \
	proto/xlio_lwip.cpp \
	proto/xlio_time.cpp \
	proto/neighbour.cpp \
	proto/neighbour_table_mgr.cpp \
	proto/netlink_socket_mgr.cpp \
	proto/L2_address.cpp \
	proto/mapping.cpp \
	proto/route_table_mgr.cpp \
	proto/route_entry.cpp \
	proto/route_val.cpp \
	proto/rule_table_mgr.cpp \
	proto/rule_entry.cpp \
	proto/rule_val.cpp \
	proto/dst_entry.cpp \
	proto/dst_entry_udp.cpp \
	proto/dst_entry_udp_mc.cpp \
	proto/dst_entry_tcp.cpp \
	proto/header.cpp \
	proto/arp.cpp \
	\
	sock/sock_stats.cpp \
	sock/sockinfo.cpp \
	sock/sockinfo_udp.cpp \
	sock/sockinfo_ulp.cpp \
	sock/sockinfo_tcp.cpp \
	sock/sockinfo_tcp_listen_context.cpp \
	sock/fd_collection.cpp \
	sock/sock-redirect.cpp \
	sock/sock-app.cpp \
	sock/sock-extra.cpp \
	sock/bind_no_port.cpp \
	\
	util/hugepage_mgr.cpp \
	util/wakeup.cpp \
	util/wakeup_pipe.cpp \
	util/blocking_wait_sock.cpp \
	util/match.cpp \
	util/utils.cpp \
	util/file_utils.cpp \
	util/instrumentation.cpp \
	util/vm_detection.cpp \
	util/sys_vars.cpp \
	util/sys_vars_configurator.cpp \
	util/data_updater.cpp \
	\
	config/change_reason.h \
	config/config_registry.h \
	config/config_strings.h \
	config/descriptors/config_descriptor.h \
	config/descriptors/parameter_descriptor.h \
	config/descriptor_providers/descriptor_provider.h \
	config/descriptor_providers/json_descriptor_provider.h \
	config/descriptor_providers/schema_analyzer.h \
	config/json_object_handle.h \
	config/json_utils.h \
	config/loaders/inline_loader.h \
	config/loaders/json_loader.h \
	config/loaders/key_resolver.h \
	config/loaders/loader.h \
	config/runtime_registry.h \
	config/config_var_definitions.h \
	config/config_var_info.h \
	config/string_utils.h \
	\
	config/config_registry.cpp \
	config/config_strings.cpp \
	config/descriptors/config_descriptor.cpp \
	config/descriptors/parameter_descriptor.cpp \
	config/descriptor_providers/json_descriptor_provider.cpp \
	config/descriptor_providers/schema_analyzer.cpp \
	config/json_object_handle.cpp \
	config/json_utils.cpp \
	config/loaders/inline_loader.cpp \
	config/loaders/json_loader.cpp \
	config/loaders/key_resolver.cpp \
	config/runtime_registry.cpp \
	config/string_utils.cpp \
	\
	$(top_builddir)/src/core/config/descriptor_providers/xlio_config_schema.h \
	\
	config_printer.cpp \
	tuning_report_printer.cpp \
	libxlio.c \
	main.cpp \
	\
	dev/xlio_allocator.h \
	dev/xlio_registrator.h \
	dev/xlio_allocator_hw.h \
	dev/xlio_heap.h \
	dev/xlio_allocator_heap.h \
	dev/buffer_pool.h \
	dev/tx_buffer_cache.h \
	dev/cq_mgr_rx.h \
	dev/cq_mgr_rx_inl.h \
	dev/cq_mgr_rx_regrq.h \
	dev/cq_mgr_rx_strq.h \
	dev/cq_mgr_tx.h \
	dev/dm_mgr.h \
	dev/gro_mgr.h \
	dev/ib_ctx_handler_collection.h \
	dev/ib_ctx_handler.h \
	dev/time_converter.h \
	dev/time_converter_ptp.h \
	dev/time_converter_rtc.h \
	dev/time_converter_ib_ctx.h \
	dev/net_device_entry.h \
	dev/net_device_table_mgr.h \
	dev/net_device_val.h \
	dev/hw_queue_rx.h \
	dev/hw_queue_tx.h \
	dev/rfs.h \
	dev/rfs_mc.h \
	dev/rfs_uc.h \
	dev/rfs_rule.h \
	dev/src_addr_selector.h \
	dev/ring.h \
	dev/ring_bond.h \
	dev/ring_slave.h \
	dev/ring_simple.h \
	dev/ring_allocation_logic.h \
	dev/wqe_send_handler.h \
	dev/xlio_ti.h \
	\
	event/command.h \
	event/delta_timer.h \
	event/event.h \
	event/event_handler_ibverbs.h \
	event/event_handler_manager.h \
	event/event_handler_manager_local.h \
	event/event_handler_rdma_cm.h \
	event/netlink_event.h \
	event/poll_group.h \
	event/timer_handler.h \
	event/vlogger_timer_handler.h \
	event/worker_thread.h \
	event/worker_thread_loop.h \
	event/worker_thread_manager.h \
	event/entity_context.h \
	event/entity_context_manager.h \
	event/job_queue.h \
	\
	ib/base/verbs_extra.h \
	ib/mlx5/ib_mlx5.h \
	\
	infra/sender.h \
	infra/subject_observer.h \
	infra/cache_subject_observer.h \
	\
	iomux/epfd_info.h \
	iomux/epoll_wait_call.h \
	iomux/io_mux_call.h \
	iomux/poll_call.h \
	iomux/select_call.h \
	\
	lwip/cc.h \
	lwip/def.h \
	lwip/err.h \
	lwip/ip_addr.h \
	lwip/opt.h \
	lwip/pbuf.h \
	lwip/tcp.h \
	lwip/tcp_impl.h \
	lwip/tcp_rto.h \
	\
	netlink/link_info.h \
	netlink/neigh_info.h \
	netlink/netlink_wrapper.h \
	netlink/route_info.h \
	\
	proto/arp.h \
	proto/mem_desc.h \
	proto/xlio_cache.h \
	proto/xlio_time.h \
	proto/dst_entry.h \
	proto/dst_entry_tcp.h \
	proto/dst_entry_udp.h \
	proto/dst_entry_udp_mc.h \
	proto/flow_tuple.h \
	proto/header.h \
	proto/ip_frag.h \
	proto/L2_address.h \
	proto/mapping.h \
	proto/mem_buf_desc.h \
	proto/neighbour.h \
	proto/neighbour_table_mgr.h \
	proto/netlink_socket_mgr.h \
	proto/route_entry.h \
	proto/route_rule_table_key.h \
	proto/route_table_mgr.h \
	proto/route_val.h \
	proto/rule_entry.h \
	proto/rule_table_mgr.h \
	proto/rule_val.h \
	proto/tls.h \
	proto/xlio_lwip.h \
	\
	sock/cleanable_obj.h \
	sock/fd_collection.h \
	sock/blocking_wait_results.h \
	sock/sock_stats.h \
	sock/sockinfo.h \
	sock/sockinfo_tcp.h \
	sock/sockinfo_tcp_listen_context.h \
	sock/sockinfo_udp.h \
	sock/sockinfo_ulp.h \
	sock/sock-redirect.h \
	sock/sock-redirect-internal.h \
	sock/sock-app.h \
	sock/tx_call_ctx.h \
	sock/sock-extra.h \
	sock/bind_no_port.h \
	\
	util/chunk_list.h \
	util/hugepage_mgr.h \
	util/if.h \
	util/instrumentation.h \
	util/libxlio.h \
	util/list.h \
	util/cached_obj_pool.h \
	util/sg_array.h \
	util/ip_address.h \
	util/sock_addr.h \
	util/relaxed_ordering.h \
	util/sysctl_reader.h \
	util/vm_detection.h \
	util/sys_vars.h \
	util/sys_vars_configurator.h \
	util/sys_vars_types.h \
	util/to_str.h \
	util/utils.h \
	util/valgrind.h \
	util/xlio_list.h \
	util/xlio_stats.h \
	util/xlio_exception.h \
	util/vtypes.h \
	util/wakeup.h \
	util/wakeup_pipe.h \
	util/blocking_wait.h \
	util/blocking_wait_sock.h \
	util/data_updater.h \
	\
	$(top_builddir)/third_party/legacy_config_parser/config_parser.h \
	config_printer.h \
	tuning_report_printer.h \
	main.h \
	xlio.h \
	xlio_extra.h \
	xlio_types.h

libxlio_la_DEPENDENCIES = \
	$(top_builddir)/src/vlogger/libvlogger.la \
	$(top_builddir)/src/state_machine/libstate_machine.la \
	$(top_builddir)/src/stats/libstats.la \
	$(top_builddir)/src/core/netlink/libnetlink.la \
	$(top_builddir)/src/core/infra/libinfra.la \
	libconfig_parser.la \
	$(LIBJSON_LIBS) \
	$(DPCP_LIB_DEPENDENCY)

if XLIO_AND_DPCP_ARE_STATIC

# Adding libdpcp.a into libxlio.so is easy - ar does this automatically.
# For adding the .o files from libdpcp.a into libxlio.a, we need to use a trick, since
# simply specifying libdpcp.a, or libdpcp.la, as a dependancy of libxlio, does not work.
# After Automake links libxlio.la, extract the .o files from libdpcp.a and add them
# to libxlio.a.
# Extract each archive member occurrence separately so duplicate member names do
# not overwrite each other. Rename every object before adding it to libxlio.a so
# it cannot replace an XLIO object with the same member name.
# Make the command fail if no DPCP object files were extracted.
all-local: libxlio.la
	@echo "Merging $(DPCP_STATIC_LIB) into .libs/libxlio.a ..."; \
	cd .libs && rm -rf dpcp_objs && mkdir -p dpcp_objs && \
	$(AR) t $(DPCP_STATIC_LIB) | \
		awk '{ occurrences[$$0]++; print occurrences[$$0], $$0 }' > dpcp_objs/members && \
	index=0; \
	while read -r occurrence member; do \
		index=$$((index + 1)); \
		case "$$member" in \
			*.o) ;; \
			*) echo "Error: Non-object member $$member found in $(DPCP_STATIC_LIB)"; exit 1 ;; \
		esac; \
		object_dir=$$(printf "dpcp_objs/%04d" "$$index"); \
		mkdir -p "$$object_dir" && \
		(cd "$$object_dir" && $(AR) xN "$$occurrence" "$(DPCP_STATIC_LIB)" "$$member") && \
		member_name=$${member##*/} && \
		renamed_name=$$(printf "dpcp_%04d_%s" "$$index" "$$member_name") && \
		mv "$$object_dir/$$member_name" "dpcp_objs/$$renamed_name" || exit 1; \
	done < dpcp_objs/members && \
	rm -f dpcp_objs/members && rm -rf dpcp_objs/[0-9][0-9][0-9][0-9] && \
	if [ -n "$$(ls -A dpcp_objs/*.o 2>/dev/null)" ]; then \
		$(AR) rcs libxlio.a dpcp_objs/*.o; \
	else \
		echo "Error: No object files extracted from $(DPCP_STATIC_LIB), look at src/core/.libs/dpcp_objs/"; \
		false; \
	fi && \
	rm -rf dpcp_objs;

endif
