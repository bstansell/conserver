#!/usr/bin/perl
# Raw conserver protocol client: prints exactly what goes over the wire.
# usage: wire.pl <port> <<'S'
#   L text      send "text\r\n"
#   B bytes     send bytes; perl escapes allowed (\x05, \xff, \r)
#   W secs      just wait and read
# 0xFF is shown as <IAC>, other control bytes as \xNN; \r\n as a newline.
use strict;
use IO::Socket::INET;
use IO::Select;
my $port = shift or die "usage: wire.pl <port>\n";
my $s = IO::Socket::INET->new(PeerAddr => '127.0.0.1', PeerPort => $port)
  or die "connect $port: $!\n";
my $sel = IO::Select->new($s);
my $eof = 0;
sub show {
    my $t = shift;
    $t =~ s/\r\n/\n/g;
    $t =~ s/\xff/<IAC>/g;
    $t =~ s/([\x00-\x09\x0b-\x1f\x7f-\xfe])/sprintf("\\x%02x", ord $1)/ge;
    $t =~ s/^/  < /mg;
    $t =~ s/\n?$/\n/;
    return $t;
}
sub slurp {
    my $wait = shift;
    my $buf = '';
    my $end = time + $wait;
    while (!$eof && $sel->can_read($wait)) {
        my $n = sysread($s, my $chunk, 65536);
        if (!$n) { $eof = 1; last; }
        $buf .= $chunk;
        $wait = 0.4;
    }
    print show($buf) if length $buf;
    print "  <EOF>\n" if $eof;
}
slurp(1);
while (my $line = <STDIN>) {
    chomp $line;
    my ($op, $arg) = split / /, $line, 2;
    $arg = '' unless defined $arg;
    last if $eof;
    if ($op eq 'L') {
        print "> $arg\n";
        syswrite($s, "$arg\r\n");
        slurp(1);
    } elsif ($op eq 'B') {
        print "> (bytes) $arg\n";
        my $b = eval qq{"$arg"};
        syswrite($s, $b);
        slurp(1);
    } elsif ($op eq 'W') {
        print "  (wait $arg)\n";
        slurp($arg);
    }
}
