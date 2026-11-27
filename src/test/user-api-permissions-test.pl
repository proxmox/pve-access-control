#!/usr/bin/perl

use v5.36;

use lib qw(..);

use Test::MockModule;
use Test::More;

use PVE::AccessControl;
use PVE::API2::User;
use PVE::Auth::PVE;
use PVE::RPCEnvironment;
use PVE::TokenConfig;

# Check root@pam and PAM realm permission boundaries in the user API handlers, running both the
# API permission check and the handler with the cluster file system and external hooks mocked out.

my (
    $user_cfg_raw,
    $lock_calls,
    $tfa_lock_calls,
    $tfa_remove_calls,
    $tfa_unlock_calls,
    $set_password_calls,
);

{

    package MockTFA;

    sub api_unlock_tfa($self, $userid) {
        $tfa_unlock_calls++;
        return 1;
    }

    sub tfa_lock_status($self, $userid) {
        return undef;
    }
}

my $read = sub($file) {
    return PVE::AccessControl::parse_user_config($file, $user_cfg_raw) if $file eq 'user.cfg';
    return { ids => { pam => { type => 'pam' }, pve => { type => 'pve' } } }
        if $file eq 'domains.cfg';
    return {} if $file eq 'datacenter.cfg';
    return bless({}, 'MockTFA') if $file eq 'priv/tfa.cfg';
    die "unexpected cfs_read_file('$file') call\n";
};

my $access_control_module = Test::MockModule->new('PVE::AccessControl');
$access_control_module->mock(
    cfs_read_file => $read,
    lock_user_config => sub($code, $errmsg = undef) {
        $lock_calls++;
        return $code->();
    },
    lock_tfa_config => sub($code, $errmsg = undef) {
        $tfa_lock_calls++;
        return $code->();
    },
    user_remove_tfa => sub($userid) {
        $tfa_remove_calls++;
        return;
    },
    domain_set_password => sub($realm, $ruid, $password) {
        $set_password_calls++;
        return;
    },
);

my $api_user_module = Test::MockModule->new('PVE::API2::User');
$api_user_module->mock(
    cfs_read_file => $read,
    cfs_write_file => sub($file, $cfg) {
        return if $file eq 'priv/tfa.cfg';
        die "unexpected cfs_write_file('$file') call\n" if $file ne 'user.cfg';
        $user_cfg_raw = PVE::AccessControl::write_user_config($file, $cfg);
    },
);

my $auth_pve_module = Test::MockModule->new('PVE::Auth::PVE');
$auth_pve_module->mock(delete_user => sub { return });

my $token_config_module = Test::MockModule->new('PVE::TokenConfig');
$token_config_module->mock(
    generate_token => sub($tokenid) { return 'secret' },
    delete_token => sub($tokenid) { return },
);

my $rpcenv = PVE::RPCEnvironment->init('cli');

sub reset_config($root_enable = 1) {
    $user_cfg_raw = <<~"EOF";
        user:root\@pam:$root_enable:0::::::
        user:admin\@pve:1:0::::::
        user:user-admin\@pve:1:0::::::
        user:alice\@pve:1:0::::::
        token:root\@pam!full:0:0::
        token:root\@pam!sep:0:1::

        group:g1::

        acl:1:/:admin\@pve:Administrator:
        acl:1:/access:user-admin\@pve:PVEUserAdmin:
        EOF
    $lock_calls = 0;
    $tfa_lock_calls = 0;
    $tfa_remove_calls = 0;
    $tfa_unlock_calls = 0;
    $set_password_calls = 0;
}

sub call($authuser, $method, $param) {
    $rpcenv->{user_cfg} = PVE::AccessControl::parse_user_config('user.cfg', $user_cfg_raw);
    $rpcenv->{aclcache} = {};
    $rpcenv->set_user($authuser);

    my $info = PVE::API2::User->map_method_by_name($method);
    eval {
        $rpcenv->check_api2_permissions($info->{permissions}, $authuser, {%$param});
        PVE::API2::User->$method({%$param});
    };
    return $@;
}

# delete_user: deleting root@pam is refused for every caller before locking user.cfg or wiping TFA
for my $caller (qw(user-admin@pve admin@pve root@pam)) {
    for my $root_enable (1, 0) {
        reset_config($root_enable);
        my $before = $user_cfg_raw;
        like(
            call($caller, 'delete_user', { userid => 'root@pam' }),
            qr/cannot delete user 'root\@pam'/,
            "$caller cannot delete root\@pam (enable=$root_enable)",
        );
        is($lock_calls, 0, "$caller rejected delete_user did not lock user.cfg");
        is($tfa_remove_calls, 0, "$caller rejected delete_user did not remove TFA");
        is($user_cfg_raw, $before, "$caller rejected delete_user left user.cfg unchanged");
    }
}

reset_config();
is(
    call('user-admin@pve', 'delete_user', { userid => 'alice@pve' }),
    '',
    'user admin can still delete a regular user',
);
unlike($user_cfg_raw, qr/^user:alice\@pve:/m, 'regular user was removed from user.cfg');
is($tfa_remove_calls, 1, 'regular user deletion removed TFA');

my $perm_denied = qr/Permission check failed/;

# update_user: only root@pam may modify root@pam (including enable/expire/keys/email/groups)
for my $caller (qw(user-admin@pve admin@pve root@pam!full)) {
    for my $case (
        ['disable', 1, { enable => 0 }],
        ['re-enable', 0, { enable => 1 }],
        ['set keys', 1, { keys => 'injectedkey1' }],
        ['set expire', 1, { expire => 12345 }],
        ['set email', 1, { email => 'attacker@example.com' }],
        ['set groups', 1, { groups => 'g1' }],
    ) {
        my ($desc, $root_enable, $extra) = $case->@*;
        reset_config($root_enable);
        my $before = $user_cfg_raw;
        like(
            call($caller, 'update_user', { userid => 'root@pam', %$extra }),
            $perm_denied,
            "$caller cannot $desc on root\@pam",
        );
        is($lock_calls, 0, "$caller rejected update_user ($desc) did not lock user.cfg");
        is($user_cfg_raw, $before, "$caller rejected update_user ($desc) left user.cfg unchanged");
    }
}

# root@pam can still disable and re-enable itself (e.g. via API or local pveum CLI)
reset_config(1);
is(
    call('root@pam', 'update_user', { userid => 'root@pam', enable => 0 }),
    '',
    'root@pam can disable itself',
);
like($user_cfg_raw, qr/^user:root\@pam:0:/m, 'root@pam is marked disabled in user.cfg');
is(
    call('root@pam', 'update_user', { userid => 'root@pam', enable => 1 }),
    '',
    'root@pam can re-enable itself',
);
like($user_cfg_raw, qr/^user:root\@pam:1:/m, 'root@pam is marked enabled again in user.cfg');
is(
    call('root@pam', 'update_user', { userid => 'root@pam', comment => 'admin' }),
    '',
    'root@pam can update its own metadata',
);
like($user_cfg_raw, qr/^user:root\@pam:1:0::::admin:/m, 'root@pam comment was updated');

reset_config();
is(
    call('user-admin@pve', 'update_user', { userid => 'alice@pve', enable => 0 }),
    '',
    'user admin can still update a regular user',
);
like($user_cfg_raw, qr/^user:alice\@pve:0:/m, 'regular user was disabled');

# unlock_tfa: only root@pam may unlock TFA for root@pam; tokens stay allowed for non-root targets
for my $caller (qw(user-admin@pve admin@pve root@pam!full)) {
    reset_config();
    like(
        call($caller, 'unlock_tfa', { userid => 'root@pam' }),
        $perm_denied,
        "$caller cannot unlock TFA for root\@pam",
    );
    is($tfa_lock_calls, 0, "$caller rejected unlock_tfa did not lock tfa.cfg");
    is($tfa_unlock_calls, 0, "$caller rejected unlock_tfa did not unlock TFA");
}

reset_config();
is(call('root@pam', 'unlock_tfa', { userid => 'root@pam' }), '', 'root@pam can unlock its own TFA');
is($tfa_unlock_calls, 1, 'root@pam unlock_tfa called api_unlock_tfa');

for my $caller (qw(user-admin@pve root@pam!full)) {
    reset_config();
    is(
        call($caller, 'unlock_tfa', { userid => 'alice@pve' }),
        '',
        "$caller can still unlock TFA for a regular user",
    );
    is($tfa_unlock_calls, 1, "$caller unlock_tfa called api_unlock_tfa for regular user");
}

# token endpoints: only root@pam may create, update, or remove tokens of root@pam
for my $caller (qw(user-admin@pve admin@pve root@pam!full)) {
    for my $case (
        ['generate privsep token', 'generate_token', { tokenid => 'new', privsep => 1 }],
        ['generate full token', 'generate_token', { tokenid => 'new', privsep => 0 }],
        ['enable privsep on token', 'update_token_info', { tokenid => 'full', privsep => 1 }],
        ['update privsep token', 'update_token_info', { tokenid => 'sep', comment => 'x' }],
        ['remove token', 'remove_token', { tokenid => 'full' }],
    ) {
        my ($desc, $method, $extra) = $case->@*;
        reset_config();
        my $before = $user_cfg_raw;
        like(
            call($caller, $method, { userid => 'root@pam', %$extra }),
            $perm_denied,
            "$caller cannot $desc for root\@pam",
        );
        is($lock_calls, 0, "$caller rejected $method ($desc) did not lock user.cfg");
        is($user_cfg_raw, $before, "$caller rejected $method ($desc) left user.cfg unchanged");
    }
}

reset_config();
is(
    call('root@pam', 'generate_token', { userid => 'root@pam', tokenid => 'new', privsep => 1 }),
    '',
    'root@pam can create a token for itself',
);
is(
    call(
        'root@pam',
        'update_token_info',
        { userid => 'root@pam', tokenid => 'new', comment => 'ok' },
    ),
    '',
    'root@pam can update its own token',
);
is(
    call('root@pam', 'remove_token', { userid => 'root@pam', tokenid => 'new' }),
    '',
    'root@pam can remove its own token',
);

# create_user: only root@pam may set a password on the pam realm
for my $caller (qw(user-admin@pve admin@pve root@pam!full)) {
    reset_config();
    my $before = $user_cfg_raw;
    like(
        call($caller, 'create_user', { userid => 'bob@pam', password => 'secret123' }),
        $perm_denied,
        "$caller cannot set password when creating a pam user",
    );
    is($lock_calls, 0, "$caller rejected create_user did not lock user.cfg");
    is($set_password_calls, 0, "$caller rejected create_user did not set password");
    is($user_cfg_raw, $before, "$caller rejected create_user left user.cfg unchanged");
}

reset_config();
is(
    call('root@pam', 'create_user', { userid => 'bob@pam', password => 'secret123' }),
    '',
    'root@pam can set password when creating a pam user',
);
is($set_password_calls, 1, 'root@pam create_user called domain_set_password');
like($user_cfg_raw, qr/^user:bob\@pam:1:/m, 'pam user created by root@pam');

for my $caller (qw(user-admin@pve admin@pve)) {
    reset_config();
    is(
        call($caller, 'create_user', { userid => 'bob@pam' }),
        '',
        "$caller can still create a pam user without password",
    );
    is($set_password_calls, 0, "$caller pam create_user without password did not set password");
    like($user_cfg_raw, qr/^user:bob\@pam:1:/m, "pam user created without password by $caller");

    reset_config();
    is(
        call($caller, 'create_user', { userid => 'bob@pve', password => 'secret123' }),
        '',
        "$caller can still create a pve user with password",
    );
    is($set_password_calls, 1, "$caller pve create_user called domain_set_password");
    like($user_cfg_raw, qr/^user:bob\@pve:1:/m, "pve user created with password by $caller");
}

# index and read_user: redact raw 'keys' to 'x' unless caller has User.Modify on the target (or is
# self), keeping non-secret TFA markers ('x', 'x!<type>') intact and exposing root@pam's raw 'keys'
# only to root@pam
sub setup_keys_config() {
    $user_cfg_raw = <<~'EOF';
        user:root@pam:1:0:::::rootsecret:
        user:auditor@pve:1:0:::::auditorsecret:
        user:user-admin@pve:1:0:::::adminsecret:
        user:group-mod@pve:1:0:::::groupmodsecret:
        user:alice@pve:1:0:::::alicesecret:
        user:bob@pve:1:0:::::bobsecret:
        user:marker@pve:1:0:::::x:
        user:oath@pve:1:0:::::x!oath:
        user:notfa@pve:1:0::::::

        group:g1:alice@pve:

        acl:1:/:auditor@pve,group-mod@pve:PVEAuditor:
        acl:1:/access:user-admin@pve:PVEUserAdmin:
        acl:1:/access/groups/g1:group-mod@pve:PVEUserAdmin:
        EOF
}

sub call_result($authuser, $method, $param) {
    $rpcenv->{user_cfg} = PVE::AccessControl::parse_user_config('user.cfg', $user_cfg_raw);
    $rpcenv->{aclcache} = {};
    $rpcenv->set_user($authuser);

    my $info = PVE::API2::User->map_method_by_name($method);
    $rpcenv->check_api2_permissions($info->{permissions}, $authuser, {%$param});
    return PVE::API2::User->$method({%$param});
}

sub index_keys($authuser) {
    setup_keys_config();
    my $list = call_result($authuser, 'index', {});
    return { map { $_->{userid} => $_->{keys} } @$list };
}

sub read_keys($authuser, $target) {
    setup_keys_config();
    my $res = call_result($authuser, 'read_user', { userid => $target });
    return $res->{keys};
}

my $auditor_idx = index_keys('auditor@pve');
is($auditor_idx->{'auditor@pve'}, 'auditorsecret', 'PVEAuditor sees own keys in index');
is($auditor_idx->{'alice@pve'}, 'x',
    'PVEAuditor gets redacted marker for other user keys in index');
is($auditor_idx->{'root@pam'}, 'x', 'PVEAuditor gets redacted marker for root@pam keys in index');
is($auditor_idx->{'marker@pve'}, 'x', 'PVEAuditor keeps x marker in index');
is($auditor_idx->{'oath@pve'}, 'x!oath', 'PVEAuditor keeps x!oath marker in index');
is(
    $auditor_idx->{'notfa@pve'},
    undef,
    'PVEAuditor gets no keys field for user without keys in index',
);
is(
    read_keys('auditor@pve', 'auditor@pve'),
    'auditorsecret',
    'PVEAuditor sees own keys in read_user',
);
is(
    read_keys('auditor@pve', 'alice@pve'),
    'x',
    'PVEAuditor gets redacted marker for other user keys in read_user',
);
is(
    read_keys('auditor@pve', 'root@pam'),
    'x',
    'PVEAuditor gets redacted marker for root@pam keys in read_user',
);
is(read_keys('auditor@pve', 'marker@pve'), 'x', 'PVEAuditor keeps x marker in read_user');
is(read_keys('auditor@pve', 'oath@pve'), 'x!oath', 'PVEAuditor keeps x!oath marker in read_user');
is(
    read_keys('auditor@pve', 'notfa@pve'),
    undef,
    'PVEAuditor gets no keys field for user without keys in read_user',
);

my $uadmin_idx = index_keys('user-admin@pve');
is($uadmin_idx->{'alice@pve'}, 'alicesecret', 'PVEUserAdmin sees regular user keys in index');
is($uadmin_idx->{'root@pam'}, 'x', 'PVEUserAdmin gets redacted marker for root@pam keys in index');
is(
    read_keys('user-admin@pve', 'alice@pve'),
    'alicesecret',
    'PVEUserAdmin sees regular user keys in read_user',
);
is(
    read_keys('user-admin@pve', 'root@pam'),
    'x',
    'PVEUserAdmin gets redacted marker for root@pam keys in read_user',
);

my $gmod_idx = index_keys('group-mod@pve');
is(
    $gmod_idx->{'alice@pve'},
    'alicesecret',
    'group-scoped User.Modify sees group member keys in index',
);
is(
    $gmod_idx->{'bob@pve'},
    'x',
    'group-scoped User.Modify gets redacted marker for non-member keys in index',
);
is(
    read_keys('group-mod@pve', 'alice@pve'),
    'alicesecret',
    'group-scoped User.Modify sees group member keys in read_user',
);
is(
    read_keys('group-mod@pve', 'bob@pve'),
    'x',
    'group-scoped User.Modify gets redacted marker for non-member keys in read_user',
);

my $alice_idx = index_keys('alice@pve');
is($alice_idx->{'alice@pve'}, 'alicesecret', 'unprivileged user sees own keys in index');

my $root_idx = index_keys('root@pam');
is($root_idx->{'root@pam'}, 'rootsecret', 'root@pam sees own keys in index');
is($root_idx->{'alice@pve'}, 'alicesecret', 'root@pam sees other user keys in index');
is(read_keys('root@pam', 'root@pam'), 'rootsecret', 'root@pam sees own keys in read_user');
is(read_keys('root@pam', 'alice@pve'), 'alicesecret', 'root@pam sees other user keys in read_user');

done_testing();
