AM_CPPFLAGS := -I$(top_srcdir)/src ${LIBNL_CFLAGS}

noinst_LTLIBRARIES = libstats.la
libstats_la_LDFLAGS = -static
libstats_la_SOURCES = \
	stats_printer.cpp \
	stats_publisher.cpp \
	stats_data_reader.h \
	rx_capture_gate.h

bin_PROGRAMS = xlio_stats
xlio_stats_LDADD= -lrt \
	libstats.la \
	$(top_builddir)/src/utils/libutils.la \
	$(top_builddir)/src/vlogger/libvlogger.la
xlio_stats_SOURCES = stats_reader.cpp rx_layout_view.cpp rx_layout_view.h rx_layout_summary.h rx_analysis_csv.h
xlio_stats_DEPENDENCIES = \
	libstats.la \
	$(top_builddir)/src/vlogger/libvlogger.la
