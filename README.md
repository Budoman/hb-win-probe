# hb-win-probe

An isolated, dispatch-only Windows CI probe that reproduces the two failing
bi-directional stream tests from hummingbird-project/hummingbird PR #747 and
captures the underlying WSASend / IOError detail, to add evidence to
apple/swift-nio#3697. It checks out the PR head fresh and runs only the two
tests; it carries no application code of its own.
