#!/usr/bin/perl

use v5.36;

use lib qw(..);

use Test::More;

use PVE::AccessControl;

# Check path normalization and that trailing newlines are rejected rather than matched by '$'.

is(PVE::AccessControl::normalize_path('/'), '/', 'root path stays /');
is(PVE::AccessControl::normalize_path('/vms/100/'), '/vms/100', 'trailing slash is stripped');
is(
    PVE::AccessControl::normalize_path('vms//100'),
    '/vms/100',
    'missing leading and duplicate slashes normalized',
);
is(PVE::AccessControl::normalize_path(''), undef, 'empty path returns undef');

for my $bad ("/vms/100\n", "/vms/100/\n", "/\n", "/vms/100\n/extra") {
    is(PVE::AccessControl::normalize_path($bad), undef, "path with newline rejected");
}

done_testing();
