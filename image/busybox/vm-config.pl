#!/usr/bin/env perl
# Keep Alpine's settings for selected applets and turn off the others.
use strict;
use warnings;
use File::Find;

@ARGV == 2 or die "usage: vm-config.pl VM_APPLETS BUSYBOX_CONFIG\n";
my ($list, $config) = @ARGV;
open my $names, '<', $list or die "$list: $!\n";
my %wanted;
while (<$names>) {
    chomp;
    next if /^#/ || /^$/;
    /^[a-z][a-z0-9-]*$/ && !$wanted{$_}++ or die "Invalid or repeated VM applet: $_\n";
}
close $names;

my (%applets, %known);
find({
    no_chdir => 1,
    wanted => sub {
        return if !/\.c$/ || !-f $_;
        open my $source, '<', $_ or die "$_: $!\n";
        while (<$source>) {
            next unless m{^//applet:\s*IF_([A-Z0-9_]+)\(\s*APPLET(?:_[A-Z0-9]+)?\(\s*([a-zA-Z0-9_.+-]+)\s*,};
            push @{ $applets{$1} }, $2;
            $known{$2} = 1;
        }
        close $source;
    },
}, '.');

my @unknown = grep { !$known{$_} } sort keys %wanted;
die "VM applets not found in the source: @unknown\n" if @unknown;
open my $input, '<', $config or die "$config: $!\n";
while (<$input>) {
    if (/^CONFIG_([A-Z0-9_]+)=y$/ && exists $applets{$1}) {
        my $symbol = $1;
        if (!grep { $wanted{$_} } @{ $applets{$symbol} }) {
            print "# CONFIG_$symbol is not set\n";
            next;
        }
    }
    print;
}
