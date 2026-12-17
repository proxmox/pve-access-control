#!/usr/bin/perl

use v5.36;

use lib qw(..);

use Crypt::OpenSSL::RSA;
use Test::MockModule;
use Test::More;

use PVE::AccessControl;
use PVE::API2::AccessControl;
use PVE::Cluster;
use PVE::RPCEnvironment;
use PVE::Ticket;

# Check that a root@pam ticket cannot mint tickets for other users once root@pam is disabled or
# expired, using a throwaway RSA key and mocked cluster state.

my $priv = Crypt::OpenSSL::RSA->generate_key(2048);
my $pub = Crypt::OpenSSL::RSA->new_public_key($priv->get_public_key_string());

my ($user_cfg_raw, $auth_calls);

my $access_control_module = Test::MockModule->new('PVE::AccessControl');
$access_control_module->mock(
    get_privkey => sub { return $priv },
    get_pubkey => sub($old = undef) {
        return if $old;
        return wantarray ? ($pub, time()) : $pub;
    },
    assemble_csrf_prevention_token => sub {
        return PVE::Ticket::assemble_csrf_prevention_token('test-csrf-secret', $_[0]);
    },
    verify_csrf_prevention_token => sub {
        my $ticket_lifetime = 3600 * 2; # 2 hours
        my $auth_graceperiod = 60 * 5; # 5 minutes
        return PVE::Ticket::verify_csrf_prevention_token(
            'test-csrf-secret', $_[0], $_[1], -$auth_graceperiod, $ticket_lifetime, $_[2],
        );
    },

    cfs_read_file => sub($file) {
        return PVE::AccessControl::parse_user_config($file, $user_cfg_raw)
            if $file eq 'user.cfg';
        return { ids => { pam => { type => 'pam' }, pve => { type => 'pve' } } }
            if $file eq 'domains.cfg';
        die "unexpected cfs_read_file('$file') call\n";
    },
    authenticate_user => sub($username, $pw, $otp, $tfa) {
        $auth_calls++;
        die "invalid credentials\n";
    },
);

my $cluster_module = Test::MockModule->new('PVE::Cluster');
$cluster_module->mock(
    get_clinfo => sub { return {} },
    log_msg => sub { return },
);

my $api_ac_module = Test::MockModule->new('PVE::API2::AccessControl');
$api_ac_module->mock(syslog => sub { return });

my $rpcenv = PVE::RPCEnvironment->init('cli');

sub set_users($root_enable, $root_expire = 0) {
    $user_cfg_raw = <<~"EOF";
        user:root\@pam:${root_enable}:${root_expire}::::::
        user:alice\@pve:1:0::::::
        EOF
    $rpcenv->{user_cfg} = PVE::AccessControl::parse_user_config('user.cfg', $user_cfg_raw);
    $rpcenv->{aclcache} = {};
    $auth_calls = 0;
}

my $root_ticket = PVE::AccessControl::assemble_ticket('root@pam');
my $alice_ticket = PVE::AccessControl::assemble_ticket('alice@pve');

set_users(1, 0);
my $res = eval {
    PVE::API2::AccessControl->create_ticket({
        username => 'alice@pve',
        password => $root_ticket,
    });
};
is($@, '', 'enabled root@pam ticket can mint a ticket for another user');
is($res->{username}, 'alice@pve', 'minted ticket is for target user');
is(
    scalar(PVE::AccessControl::verify_ticket($res->{ticket}, 1)),
    'alice@pve',
    'returned ticket verifies as target user',
);
is($auth_calls, 0, 'authenticate_user was not called for valid enabled root@pam ticket');

set_users(0, 0);
$res = eval {
    PVE::API2::AccessControl->create_ticket({
        username => 'alice@pve',
        password => $root_ticket,
    });
};
like(
    $@,
    qr/authentication failure/,
    'disabled root@pam ticket cannot mint a ticket for another user',
);
is($auth_calls, 0, 'disabled root@pam ticket is not passed to authenticate_user');

set_users(1, 1);
$res = eval {
    PVE::API2::AccessControl->create_ticket({
        username => 'alice@pve',
        password => $root_ticket,
    });
};
like(
    $@,
    qr/authentication failure/,
    'expired root@pam ticket cannot mint a ticket for another user',
);
is($auth_calls, 0, 'expired root@pam ticket is not passed to authenticate_user');

set_users(0, 0);
$res = eval {
    PVE::API2::AccessControl->create_ticket({
        username => 'root@pam',
        password => $root_ticket,
    });
};
like($@, qr/authentication failure/, 'disabled root@pam ticket cannot renew itself');

set_users(0, 0);
$res = eval {
    PVE::API2::AccessControl->create_ticket({
        username => 'alice@pve',
        password => $alice_ticket,
    });
};
is($@, '', 'regular user ticket still renews itself when root@pam is disabled');
is($res->{username}, 'alice@pve', 'renewed ticket is for regular user');
is($auth_calls, 0, 'authenticate_user was not called for regular user self-renewal');

done_testing();
