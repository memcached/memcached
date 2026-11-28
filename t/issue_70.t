#!/usr/bin/env perl

use strict;
use Test::More tests => 7;
use FindBin qw($Bin);
use lib "$Bin/lib";
use MemcachedTest;

my $server = new_memcached();
my $sock = $server->sock;

print $sock "set issue70 0 0 0\r\n\r\n";
is (scalar <$sock>, "STORED\r\n", "stored issue70");

# Invalid set length is a protocol desync, so the connection will close
# and we need to open a new one.
print $sock "set issue70 0 0 -1\r\ndoot\r\n";
is (scalar <$sock>, "CLIENT_ERROR bad command line format\r\n");
is (scalar <$sock>, undef, "ERROR syntax caused connection close");
$sock = $server->new_sock;

print $sock "set issue70 0 0 4294967295\r\n";
is (scalar <$sock>, "CLIENT_ERROR bad command line format\r\n");
is (scalar <$sock>, undef, "ERROR syntax caused connection close");
$sock = $server->new_sock;

print $sock "set issue70 0 0 2147483647\r\nscoobyscoobydoo";
is (scalar <$sock>, "CLIENT_ERROR bad command line format\r\n");
is (scalar <$sock>, undef, "ERROR syntax caused connection close");
