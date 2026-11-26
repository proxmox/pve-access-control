#!/usr/bin/perl

use v5.36;

use lib qw(..);

use Test::MockModule;
use Test::More;

use PVE::AccessControl;
use PVE::API2::OpenId;
use PVE::RPCEnvironment;

# Check that OpenID autocreate validates the IdP email claim and omits invalid values instead of
# aborting login or injecting lines into user.cfg, and that write_user_config drops raw email/keys
# values containing delimiters or line breaks as defense in depth.

my ($user_cfg_raw, $claims, @syslog);

my $domains_cfg = {
    ids => {
        oidc => {
            type => 'openid',
            'issuer-url' => 'https://oidc.invalid',
            'client-id' => 'test',
            autocreate => 1,
        },
    },
};

my $access_control_module = Test::MockModule->new('PVE::AccessControl');
$access_control_module->mock(
    lock_user_config => sub { $_[0]->() },
    assemble_ticket => sub { 'ticket' },
    assemble_csrf_prevention_token => sub { 'csrf' },
);

my $openid_api_module = Test::MockModule->new('PVE::API2::OpenId');
$openid_api_module->mock(
    cfs_read_file => sub($file) {
        return $domains_cfg if $file eq 'domains.cfg';
        return PVE::AccessControl::parse_user_config($file, $user_cfg_raw)
            if $file eq 'user.cfg';
        die "unexpected cfs_read_file('$file') call\n";
    },
    cfs_write_file => sub($file, $cfg) {
        die "unexpected cfs_write_file('$file') call\n" if $file ne 'user.cfg';
        $user_cfg_raw = PVE::AccessControl::write_user_config($file, $cfg);
    },
    syslog => sub { push @syslog, $_[1] },
);

my $cluster_module = Test::MockModule->new('PVE::Cluster');
$cluster_module->mock(
    cfs_read_file => sub($file) {
        die "unexpected cfs_read_file('$file') call\n" if $file ne 'datacenter.cfg';
        return {};
    },
    get_clinfo => sub { {} },
    log_msg => sub { },
);

my $openid_rs_module = Test::MockModule->new('PVE::RS::OpenId');
$openid_rs_module->mock(
    verify_public_auth_state => sub { ('oidc', {}) },
    discover => sub { bless {}, 'TestOpenIdClient' },
);

package TestOpenIdClient {
    sub verify_authorization_code { return $claims }
}

my $rpcenv = PVE::RPCEnvironment->init('cli');

sub run_login($test_claims) {
    $user_cfg_raw = "user:root\@pam:1:0::::::\n";
    $rpcenv->{user_cfg} = PVE::AccessControl::parse_user_config('user.cfg', $user_cfg_raw);
    $rpcenv->{aclcache} = {};
    @syslog = ();
    $claims = $test_claims;
    return eval {
        PVE::API2::OpenId->login({
            state => 'state',
            code => 'code',
            'redirect-url' => 'https://pve.invalid',
        });
    };
}

my $res = run_login({ sub => 'alice', email => 'alice@example.org' });
is($@, '', 'autocreate succeeds with a valid email claim');
is($res->{username}, 'alice@oidc', 'valid email login returns expected username');
my $cfg = PVE::AccessControl::parse_user_config('user.cfg', $user_cfg_raw);
is($cfg->{users}->{'alice@oidc'}->{email}, 'alice@example.org', 'valid email is stored');
ok(!@syslog, 'no warning logged for valid email') or diag(@syslog);

for my $case (
    ['newline ACL injection', "eve\@example.org\nacl:1:/:eve\@oidc:Administrator:"],
    ['CR injection', "eve\@example.org\racl:1:/:eve\@oidc:Administrator:"],
    ['colon field injection', 'eve@example.org::injectedkeys'],
    ['overlong email (>254 chars)', ('a' x 245) . '@example.org'],
    ['non-email string', 'not-an-email'],
    ['non-scalar claim', ['eve@example.org']],
) {
    my ($desc, $bad_email) = $case->@*;
    $res = run_login({ sub => 'eve', email => $bad_email });
    is($@, '', "autocreate login still succeeds with invalid email ($desc)");
    is($res->{username}, 'eve@oidc', "username returned for $desc");

    $cfg = PVE::AccessControl::parse_user_config('user.cfg', $user_cfg_raw);
    is($cfg->{users}->{'eve@oidc'}->{email}, undef, "invalid email omitted ($desc)");
    is($cfg->{users}->{'eve@oidc'}->{keys}, undef, "no keys injected ($desc)");
    is_deeply(
        $cfg->{acl_root}->{users} // {}, {}, "no ACL injected into user.cfg ($desc)",
    );
    ok(
        scalar(grep { /email claim.*invalid/ } @syslog), "warning logged for invalid email ($desc)",
    );
}

# Defense-in-depth in write_user_config: warn and omit email/keys with delimiters or line breaks
for my $field (qw(email keys)) {
    for my $bad ("bad\nacl:1:/:eve\@oidc:Administrator:", "bad\rline", 'bad:field') {
        my $in_cfg = PVE::AccessControl::parse_user_config(
            'user.cfg',
            "user:root\@pam:1:0::::::\nuser:eve\@oidc:1:0::::::\n",
        );
        $in_cfg->{users}->{'eve@oidc'}->{$field} = $bad;

        my @warnings;
        my $written = do {
            local $SIG{__WARN__} = sub { push @warnings, $_[0] };
            PVE::AccessControl::write_user_config('user.cfg', $in_cfg);
        };
        ok(defined($written), "write_user_config did not die on bad $field");
        ok(
            scalar(grep { /ignore invalid $field for user 'eve\@oidc'/ } @warnings),
            "write_user_config warned on bad $field",
        );
        unlike($written, qr/^acl:1:\/:eve\@oidc:/m, "no ACL line injected via $field");

        my $reparsed = PVE::AccessControl::parse_user_config('user.cfg', $written);
        is($reparsed->{users}->{'eve@oidc'}->{$field}, undef, "bad $field omitted on round-trip");
        is_deeply(
            $reparsed->{acl_root}->{users} // {},
            {},
            "no ACL present after round-trip ($field)",
        );
    }
}

done_testing();
