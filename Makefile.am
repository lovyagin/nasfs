# Main Makefile.am for NASFS

# Subdirectories to build
SUBDIRS = common server client tests

# Flag for aclocal to find macros in the m4 directory
ACLOCAL_AMFLAGS = -I m4

# Files to include in the distribution but not part of the build
EXTRA_DIST = README.md CONTRIBUTING.md LICENSE CMakeLists.txt autogen.sh autoclean.sh \
    AGENTS.md ANALYSIS.md REFACTOR_PLAN.md .clangd \
    docs/ARCHITECTURE.md docs/AUDIT.md docs/DOXYGEN.md docs/OPERATIONS.md \
    docs/PROTOCOL.md docs/READ_CACHE.md docs/TRANSFERS.md docs/VERSIONED_TRANSFERS.md \
    docs/history/ANALYSIS.md docs/history/AUDIT.md docs/history/REFACTOR_PLAN.md \
    docs/Docs.cmake docs/Doxyfile.in docs/DoxygenHeader.html docs/version-switcher.css \
    docs/check-html.py docs/link-repository-files.py docs/assets/nasfs-mark.svg \
    .github/workflows/ci.yml .github/scripts/pages_refs.py .github/scripts/render-pages.py \
    scripts/analyze/clang-sa.py scripts/analyze/codeql-coverage.py scripts/analyze/codeql.sh \
    scripts/analyze/codeql/compiled-files.ql scripts/analyze/codeql/qlpack.yml \
    scripts/analyze/joern.sh scripts/analyze/lib.sh scripts/analyze/query.sc \
    scripts/analyze/quick.sh scripts/analyze/sanitizers.sh scripts/analyze/setup.sh scripts/analyze/static.sh \
    utils/nasfsctl.in utils/nasfs_optimizer.c systemd/nasfs.service.in \
    server/config/nasfs.conf.in

edit_paths = sed \
	-e 's|[@]NASFS_BINDIR[@]|$(bindir)|g' \
	-e 's|[@]NASFS_SYSCONFDIR[@]|$(sysconfdir)/nasfs|g' \
	-e 's|[@]NASFS_LOCALSTATEDIR[@]|$(localstatedir)|g' \
	-e 's|[@]NASFS_DATADIR[@]|$(datadir)|g'

bin_SCRIPTS = utils/nasfsctl

nasfsconfdir = $(sysconfdir)/nasfs
nodist_nasfsconf_DATA = nasfs.conf

if INSTALL_SYSTEMD
systemdunitdir = $(systemdsystemunitdir)
dist_systemdunit_DATA = systemd/nasfs.service
endif

CLEANFILES = utils/nasfsctl systemd/nasfs.service nasfs.conf
BUILT_SOURCES = utils/nasfsctl systemd/nasfs.service nasfs.conf

nasfs.conf: server/config/nasfs.conf.in Makefile
	$(edit_paths) $< > $@

utils/nasfsctl: utils/nasfsctl.in Makefile
	$(MKDIR_P) $(@D)
	$(edit_paths) $< > $@
	chmod 755 $@

systemd/nasfs.service: systemd/nasfs.service.in Makefile
	$(MKDIR_P) $(@D)
	$(edit_paths) $< > $@

if INSTALL_SYSTEMD
install-data-hook: systemd/nasfs.service
	$(MKDIR_P) $(DESTDIR)$(systemdunitdir)
	$(INSTALL_DATA) systemd/nasfs.service $(DESTDIR)$(systemdunitdir)/nasfs.service
endif

install-data-local:
	$(MKDIR_P) -m 755 "$(DESTDIR)$(datadir)/nasfs/storage"
	$(MKDIR_P) "$(DESTDIR)$(localstatedir)/run/nasfs"
	$(MKDIR_P) "$(DESTDIR)$(localstatedir)/log/nasfs"
	chmod 755 "$(DESTDIR)$(localstatedir)/run/nasfs"
	chmod 755 "$(DESTDIR)$(localstatedir)/log/nasfs"
