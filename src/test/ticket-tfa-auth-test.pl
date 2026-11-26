#!/usr/bin/perl

use v5.36;

use lib qw(..);

use Crypt::OpenSSL::RSA;
use Test::MockModule;
use Test::More;

use PVE::AccessControl;
use PVE::API2::AccessControl;
use PVE::Auth::PVE;
use PVE::Cluster;
use PVE::RPCEnvironment;

# Check TFA handling in POST /access/ticket, including one-step 'otp' login.

my $priv = Crypt::OpenSSL::RSA->generate_key(2048);
my $pub = Crypt::OpenSSL::RSA->new_public_key($priv->get_public_key_string());

my @syslog;

package MockTFAConfig {
    sub new($class) { return bless {}, $class }

    sub authentication_challenge($self, $username) {
        return '{"totp":true}' if $username eq 'tfauser@pve';
        return undef;
    }

    sub authentication_verify2($self, $username, $challenge, $response) {
        return { result => ($response eq 'totp:123456' ? 1 : 0) };
    }
}

my $user_cfg_raw = <<~'EOF';
    user:root@pam:1:0::::::
    user:tfauser@pve:1:0::::::
    user:plain@pve:1:0::::::

    acl:1:/:tfauser@pve,plain@pve:PVEAuditor:
    EOF

my $tfa_cfg = MockTFAConfig->new();

my $access_control_module = Test::MockModule->new('PVE::AccessControl');
$access_control_module->mock(
    get_privkey => sub { return $priv },
    get_pubkey => sub($old = undef) {
        return if $old;
        return wantarray ? ($pub, time()) : $pub;
    },
    get_csrf_secret => sub { return 'test-csrf-secret' },
    cfs_read_file => sub($file) {
        return PVE::AccessControl::parse_user_config($file, $user_cfg_raw)
            if $file eq 'user.cfg';
        return { ids => { pam => { type => 'pam' }, pve => { type => 'pve' } } }
            if $file eq 'domains.cfg';
        return {} if $file eq 'datacenter.cfg';
        return $tfa_cfg if $file eq 'priv/tfa.cfg';
        die "unexpected cfs_read_file('$file') call\n";
    },
);

my $auth_pve_module = Test::MockModule->new('PVE::Auth::PVE');
$auth_pve_module->mock(
    authenticate_user => sub($class, $cfg, $realm, $ruid, $pw) {
        die "invalid password\n" if ($pw // '') ne 'goodpw';
        return 1;
    },
);

my $cluster_module = Test::MockModule->new('PVE::Cluster');
$cluster_module->mock(
    get_clinfo => sub { return {} },
    log_msg => sub { return },
);

my $api_ac_module = Test::MockModule->new('PVE::API2::AccessControl');
$api_ac_module->mock(syslog => sub { push @syslog, $_[1] });

my $rpcenv = PVE::RPCEnvironment->init('cli');
$rpcenv->{user_cfg} = PVE::AccessControl::parse_user_config('user.cfg', $user_cfg_raw);
$rpcenv->{aclcache} = {};

# Single-step ticket login with valid immediate otp returns a full ticket (no NeedTFA)
my $res = eval {
    PVE::API2::AccessControl->create_ticket({
        username => 'tfauser@pve',
        password => 'goodpw',
        otp => 'totp:123456',
    });
};
is($@, '', 'one-step ticket login with valid immediate otp succeeds');
is($res->{NeedTFA}, undef, 'one-step ticket login does not leave NeedTFA set');
is(
    scalar(PVE::AccessControl::verify_ticket($res->{ticket}, 1)),
    'tfauser@pve',
    'one-step ticket login issues a full ticket for the user',
);

# Two-step ticket login without otp still returns a NeedTFA challenge ticket
$res = eval {
    PVE::API2::AccessControl->create_ticket({
        username => 'tfauser@pve',
        password => 'goodpw',
    });
};
is($@, '', 'password-only ticket login for TFA user still issues a challenge');
is($res->{NeedTFA}, 1, 'NeedTFA is set when otp is omitted');
is(
    PVE::AccessControl::verify_ticket($res->{ticket}, 1),
    undef,
    'challenge ticket is not accepted as a full ticket',
);

done_testing();
