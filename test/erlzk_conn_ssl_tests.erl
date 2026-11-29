%% Tests of the TLS transport ({ssl, [ssl:tls_client_option()]} connection option) and of the
%% plain transport, against a fake ZooKeeper server: no real ZooKeeper is needed.
%%
%% The fake server speaks just enough of the wire protocol ({packet, 4} framing): it answers the
%% connect request (a new session, or the session the client asks for), pings, closeSession and
%% replies no_node to every other request. It reports what it sees to the test process as
%% {fake_zk, Handler, Event, ...} messages. Modes change its behaviour for one test.
%%
%% rebar.config's test profile compiles erlzk with zk_connect_timeout = ?CONNECT_TIMEOUT.
-module(erlzk_conn_ssl_tests).

-include_lib("eunit/include/eunit.hrl").
-include_lib("public_key/include/public_key.hrl").

%% runs on a peer node
-export([peer_check/3]).

-define(SESSION_ID, 16#0102030405060708).
-define(PASSWORD, <<"0123456789abcdef">>).
-define(ZXID, 7).
-define(TIMEOUT, 30000).
-define(CONNECT_TIMEOUT, 2000).
-define(WAIT, 5000).
-define(QUIET, 1500).
-define(SERVER_NAME, "localhost").

%% ===================================================================
%% Fixture
%% ===================================================================
erlzk_conn_ssl_test_() ->
    {setup, fun setup/0, fun cleanup/1,
     fun(Certs) ->
         [{timeout, 60, {Title, fun() -> try Test(Certs) after stop_connections() end end}} || {Title, Test} <- [
             {"TLS connect, request and monitor connected", fun tls_connect/1},
             {"TLS host name mismatch is refused", fun tls_wrong_host_name/1},
             {"TLS host name from a server_name_indication option", fun tls_sni_option_overrides_host/1},
             {"TLS wildcard certificate (https host name matching)", fun tls_wildcard/1},
             {"TLS to an IP address checks the IP SAN", fun tls_ip_address/1},
             {"TLS server requires a client certificate", fun tls_no_client_cert/1},
             {"TLS pings", fun tls_ping/1},
             {"TLS reconnect keeps the session", fun tls_reconnect_same_session/1},
             {"TLS ssl_error reconnects with the session", fun tls_ssl_error/1},
             {"TLS server closes during the connect exchange", fun tls_closed_during_connect/1},
             {"TLS first connect fails, reconnect still TLS", fun tls_first_connect_fails/1},
             {"TLS session expired, new session still TLS", fun tls_session_expired/1},
             {"TLS silent peer does not block the connection", fun tls_frozen_peer/1},
             {"TLS handshake within the connect timeout", fun tls_connect_timeout/1},
             {"TLS close sends closeSession", fun tls_close_sends_close_session/1},
             {"TLS kill_session", fun tls_kill_session/1},
             {"bad ssl option", fun bad_ssl_option/1},
             {"ssl started only when used (peer node)", fun ssl_started_only_when_used/1},
             {"plain TCP regression", fun plain_regression/1},
             {"concurrent connections (plain and TLS)", fun concurrent_connections/1}
         ]]
     end}.

setup() ->
    #{level := Level} = logger:get_primary_config(),
    logger:set_primary_config(level, none),
    {ok, _} = application:ensure_all_started(ssl),
    ok = erlzk:start(),
    #{level => Level,
      good => test_certs([{dNSName, ?SERVER_NAME}]),
      wrong => test_certs([{dNSName, "zookeeper-0.example.invalid"}]),
      wildcard => test_certs([{dNSName, "*.zk.example.invalid"}]),
      ip => test_certs([{iPAddress, <<127, 0, 0, 1>>}])}.

cleanup(#{level := Level}) ->
    erlzk:stop(),
    logger:set_primary_config(level, Level).

%% CA -> intermediate -> peer for both sides, ECDSA P-256 like the workload SVIDs.
test_certs(ServerSAN) ->
    Key = [{key, {namedCurve, secp256r1}}, {digest, sha256}],
    SAN = #'Extension'{extnID = ?'id-ce-subjectAltName', extnValue = ServerSAN, critical = false},
    #{server_config := ServerConfig, client_config := ClientConfig} =
        public_key:pkix_test_data(#{server_chain => #{root => Key, intermediates => [Key],
                                                      peer => [{extensions, [SAN]} | Key]},
                                    client_chain => #{root => Key, intermediates => [Key],
                                                      peer => Key}}),
    #{server => [{verify, verify_peer}, {fail_if_no_peer_cert, true}, {versions, ['tlsv1.3']} | ServerConfig],
      client => [{verify, verify_peer}, {versions, ['tlsv1.3']} | ClientConfig]}.

%% ===================================================================
%% Tests
%% ===================================================================
tls_connect(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    {Handler, #{session_id := 0}} = expect_connect_request(),
    expect_monitor(connected, Port),
    ?assertEqual({error, no_node}, erlzk:exists(Pid, "/a")),
    ?assertMatch({fake_zk, Handler, request, _}, expect(request)),
    close(Pid),
    stop_server(Server).

tls_wrong_host_name(#{wrong := #{server := ServerOpts, client := ClientOpts}}) ->
    % the client trusts the server's CA, but the certificate is for another host
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    % the client refuses the certificate (hostname_check_failed) and tells the server so
    ?assertMatch({fake_zk, _, handshake_error, {tls_alert, {bad_certificate, _}}}, expect(handshake_error)),
    assert_not_connected(),
    ?assert(is_process_alive(Pid)), % keeps retrying
    close_unconnected(Pid),
    stop_server(Server).

tls_sni_option_overrides_host(#{wrong := #{server := ServerOpts, client := ClientOpts0}}) ->
    % a server_name_indication given in the ssl options wins over the configured host
    ClientOpts = [{server_name_indication, "zookeeper-0.example.invalid"} | ClientOpts0],
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    expect_connect_request(),
    expect_monitor(connected, Port),
    close(Pid),
    stop_server(Server).

tls_wildcard(#{wildcard := #{server := ServerOpts, client := ClientOpts0}}) ->
    % *.zk.example.invalid matches only with the https match fun erlzk adds (OTP's default
    % host name check does not do wildcards); the SNI option only names the host
    ClientOpts = [{server_name_indication, "zookeeper-0.zk.example.invalid"} | ClientOpts0],
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    expect_connect_request(),
    expect_monitor(connected, Port),
    close(Pid),
    stop_server(Server).

tls_ip_address(#{ip := #{server := ServerOpts, client := ClientOpts},
                 good := #{server := NameServerOpts, client := NameClientOpts}}) ->
    % an IP address as host: no SNI, the certificate's IP SAN must match the address
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{"127.0.0.1", Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    expect_connect_request(),
    expect_monitor(connected, Port),
    close(Pid),
    stop_server(Server),
    % a certificate with only a DNS name does not match the address
    {Server2, Port2} = start_server(ssl, NameServerOpts),
    {ok, Pid2} = erlzk:connect([{"127.0.0.1", Port2}], ?TIMEOUT, [{monitor, self()}, {ssl, NameClientOpts}]),
    ?assertMatch({fake_zk, _, handshake_error, {tls_alert, {bad_certificate, _}}}, expect(handshake_error)),
    assert_not_connected(),
    close_unconnected(Pid2),
    stop_server(Server2).

tls_no_client_cert(#{good := #{server := ServerOpts, client := ClientOpts0}}) ->
    ClientOpts = [Opt || Opt={Key, _} <- ClientOpts0, Key =/= cert, Key =/= key],
    {Server, Port} = start_server(ssl, ServerOpts),
    {Time, {ok, Pid}} = timer:tc(fun() ->
        erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}])
    end, millisecond),
    % TLS 1.3: the handshake completes on the client, the rejection arrives as ssl_error while
    % erlzk waits for the connect reply; it must end the attempt at once
    ?assert(Time < ?CONNECT_TIMEOUT div 2),
    ?assertMatch({fake_zk, _, handshake_error, {tls_alert, {certificate_required, _}}}, expect(handshake_error)),
    assert_not_connected(),
    ?assert(is_process_alive(Pid)),
    close_unconnected(Pid),
    stop_server(Server).

tls_ping(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    % session timeout 3 s: a ping every second while idle
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], 3000, [{monitor, self()}, {ssl, ClientOpts}]),
    {Handler, _} = expect_connect_request(),
    expect_monitor(connected, Port),
    ?assertMatch({fake_zk, Handler, ping, _}, expect(ping)),
    ?assertMatch({fake_zk, Handler, ping, _}, expect(ping)),
    close(Pid),
    stop_server(Server).

tls_reconnect_same_session(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    reconnect_same_session(ssl, ServerOpts, [{ssl, ClientOpts}]).

tls_ssl_error(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    {Handler1, _} = expect_connect_request(),
    expect_monitor(connected, Port),
    Pid ! {ssl_error, conn_socket(Pid), injected},
    expect_monitor(disconnected, Port),
    {Handler2, Request} = expect_connect_request(),
    ?assertNotEqual(Handler1, Handler2),
    ?assertMatch(#{session_id := ?SESSION_ID, password := ?PASSWORD}, Request),
    expect_monitor(connected, Port),
    close(Pid),
    stop_server(Server).

tls_closed_during_connect(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    % the server closes after the handshake instead of answering the connect request: ssl_closed
    % ends the attempt at once, not after the connect timeout
    {Server, Port} = start_server(ssl, ServerOpts, #{mode => close_on_connect}),
    {Time, {ok, Pid}} = timer:tc(fun() ->
        erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}])
    end, millisecond),
    expect_connect_request(),
    ?assert(Time < ?CONNECT_TIMEOUT div 2),
    % it retries (connect requests every second), never connected
    receive {connected, _, _} = Msg -> erlang:error({unexpected, Msg}) after ?QUIET -> ok end,
    close_unconnected(Pid),
    stop_server(Server).

tls_first_connect_fails(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    % nothing listens yet: the first attempt fails in init, the reconnect loop must still use TLS
    Port = free_port(),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    {Server, Port} = start_server(ssl, ServerOpts, #{port => Port}),
    expect_connect_request(),
    expect_monitor(connected, Port),
    close(Pid),
    stop_server(Server).

tls_session_expired(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    % the server refuses to resume the session: the new session must be made over TLS too
    {Server, Port} = start_server(ssl, ServerOpts, #{mode => expire_resumes}),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    {Handler1, #{session_id := 0}} = expect_connect_request(),
    expect_monitor(connected, Port),
    Handler1 ! close,
    expect_monitor(disconnected, Port),
    ?assertMatch({_, #{session_id := ?SESSION_ID}}, expect_connect_request()),
    expect_monitor(expired, Port),
    ?assertMatch({_, #{session_id := 0}}, expect_connect_request()),
    expect_monitor(connected, Port),
    close(Pid),
    stop_server(Server).

tls_frozen_peer(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    % the peer stops reading and answering (relay suspended): dropping the connection must not
    % wait for the peer's close_notify (ssl:close/1 alone would block the process 5 s)
    {Server, ServerPort} = start_server(ssl, ServerOpts),
    {Relay, Port} = start_relay(ServerPort),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    expect_connect_request(),
    expect_monitor(connected, Port),
    erlang:suspend_process(Relay),
    erlzk_conn:no_heartbeat(Pid),
    {Time, _} = timer:tc(fun() -> expect_monitor(disconnected, Port) end, millisecond),
    ?assert(Time < 1000),
    {StateTime, _} = timer:tc(fun() -> sys:get_state(Pid, 1000) end, millisecond),
    ?assert(StateTime < 1000),
    exit(Relay, kill),
    close_unconnected(Pid),
    stop_server(Server).

tls_connect_timeout(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    % TCP is accepted, the TLS handshake never answered: the attempt ends after one connect
    % timeout for TCP connect + handshake together
    {Server, Port} = start_server(ssl, ServerOpts, #{mode => silent}),
    {Time, {ok, Pid}} = timer:tc(fun() ->
        erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}])
    end, millisecond),
    ?assert(Time >= ?CONNECT_TIMEOUT - 100),
    ?assert(Time < ?CONNECT_TIMEOUT + 500),
    close_unconnected(Pid),
    stop_server(Server).

tls_close_sends_close_session(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    close_sends_close_session(ssl, ServerOpts, [{ssl, ClientOpts}]).

tls_kill_session(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    {Server, Port} = start_server(ssl, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    {Handler1, _} = expect_connect_request(),
    expect_monitor(connected, Port),
    ?assertEqual(ok, erlzk:kill_session(Pid)),
    % a second TLS connection joins the session, then closes it
    {Handler2, Request} = expect_connect_request(),
    ?assertNotEqual(Handler1, Handler2),
    ?assertMatch(#{session_id := ?SESSION_ID, password := ?PASSWORD}, Request),
    ?assertMatch({fake_zk, Handler2, close_session, _}, expect(close_session)),
    ?assert(is_process_alive(Handler1)),
    close(Pid),
    stop_server(Server).

bad_ssl_option(#{good := #{client := ClientOpts}}) ->
    ?assertMatch({error, {{bad_option, {ssl, true}}, _}}, erlzk:connect([{?SERVER_NAME, 2181}], ?TIMEOUT, [{ssl, true}])),
    % socket options are erlzk's
    ?assertMatch({error, {{bad_option, {ssl, [{active, false}, list]}}, _}},
                 erlzk:connect([{?SERVER_NAME, 2181}], ?TIMEOUT, [{ssl, [{active, false}, list | ClientOpts]}])).

ssl_started_only_when_used(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    % a fresh node: this one runs ssl for the fake servers
    {PlainServer, PlainPort} = start_server(gen_tcp, []),
    {TlsServer, TlsPort} = start_server(ssl, ServerOpts),
    Paths = lists:append([["-pa", filename:dirname(code:which(M))] || M <- [erlzk, ?MODULE]]),
    {ok, Peer, _Node} = peer:start_link(#{connection => standard_io, args => Paths}),
    try
        ?assertEqual(#{plain => connected, ssl_after_plain => false, tls => connected, ssl_after_tls => true},
                     peer:call(Peer, ?MODULE, peer_check, [PlainPort, TlsPort, ClientOpts], 30000))
    after
        peer:stop(Peer)
    end,
    stop_server(PlainServer),
    stop_server(TlsServer).

peer_check(PlainPort, TlsPort, ClientOpts) ->
    logger:set_primary_config(level, none),
    ok = erlzk:start(),
    SslRunning = fun() -> lists:keymember(ssl, 1, application:which_applications()) end,
    Connected = fun() -> receive {connected, _, _} -> connected after ?WAIT -> not_connected end end,
    {ok, Plain} = erlzk:connect([{?SERVER_NAME, PlainPort}], ?TIMEOUT, [{monitor, self()}]),
    PlainResult = Connected(),
    SslAfterPlain = SslRunning(),
    ok = erlzk:close(Plain),
    {ok, Tls} = erlzk:connect([{?SERVER_NAME, TlsPort}], ?TIMEOUT, [{monitor, self()}, {ssl, ClientOpts}]),
    TlsResult = Connected(),
    SslAfterTls = SslRunning(),
    ok = erlzk:close(Tls),
    #{plain => PlainResult, ssl_after_plain => SslAfterPlain, tls => TlsResult, ssl_after_tls => SslAfterTls}.

plain_regression(_Certs) ->
    {Server, Port} = start_server(gen_tcp, []),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], 3000, [{monitor, self()}]),
    {Handler, #{session_id := 0}} = expect_connect_request(),
    expect_monitor(connected, Port),
    ?assertEqual({error, no_node}, erlzk:exists(Pid, "/a")),
    ?assertMatch({fake_zk, Handler, ping, _}, expect(ping)),
    close(Pid),
    stop_server(Server),
    reconnect_same_session(gen_tcp, [], []),
    close_sends_close_session(gen_tcp, [], []).

%% two sessions open at the same time (one plain, one TLS), each with its own pid; closing one
%% leaves the other working
concurrent_connections(#{good := #{server := ServerOpts, client := ClientOpts}}) ->
    {PlainServer, PlainPort} = start_server(gen_tcp, []),
    {TlsServer, TlsPort} = start_server(ssl, ServerOpts),
    {ok, Plain} = erlzk:connect([{?SERVER_NAME, PlainPort}], 3000, [{monitor, self()}]),
    _ = expect_connect_request(),
    expect_monitor(connected, PlainPort),
    {ok, Tls} = erlzk:connect([{?SERVER_NAME, TlsPort}], 3000, [{monitor, self()}, {ssl, ClientOpts}]),
    _ = expect_connect_request(),
    expect_monitor(connected, TlsPort),
    ?assertNotEqual(Plain, Tls),
    ?assertEqual(2, length(supervisor:which_children(erlzk_conn_sup))),
    close(Plain),
    ?assertEqual({error, no_node}, erlzk:exists(Tls, "/a")),
    close(Tls),
    stop_server(PlainServer),
    stop_server(TlsServer).

%% ===================================================================
%% Shared scenarios (TLS and plain)
%% ===================================================================
reconnect_same_session(Transport, ServerOpts, ClientOpts) ->
    {Server, Port} = start_server(Transport, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()} | ClientOpts]),
    {Handler1, #{session_id := 0}} = expect_connect_request(),
    expect_monitor(connected, Port),
    ?assertEqual({error, no_node}, erlzk:exists(Pid, "/a")), % the reply carries zxid ?ZXID
    Handler1 ! close,
    expect_monitor(disconnected, Port),
    {Handler2, Request} = expect_connect_request(),
    ?assertNotEqual(Handler1, Handler2),
    ?assertMatch(#{session_id := ?SESSION_ID, password := ?PASSWORD, last_zxid := ?ZXID}, Request),
    expect_monitor(connected, Port),
    ?assertEqual({error, no_node}, erlzk:exists(Pid, "/a")),
    close(Pid),
    stop_server(Server).

close_sends_close_session(Transport, ServerOpts, ClientOpts) ->
    {Server, Port} = start_server(Transport, ServerOpts),
    {ok, Pid} = erlzk:connect([{?SERVER_NAME, Port}], ?TIMEOUT, [{monitor, self()} | ClientOpts]),
    {Handler, _} = expect_connect_request(),
    expect_monitor(connected, Port),
    ok = erlzk:close(Pid),
    % closeSession is xid 1, opcode -11
    ?assertMatch({fake_zk, Handler, close_session, 1}, expect(close_session)),
    stop_server(Server).

%% ===================================================================
%% Helpers
%% ===================================================================
%% erlzk_conn_sup starts every connection with the same child id: a test that failed with
%% its connection open must not break the next one
stop_connections() ->
    [exit(Pid, kill) || {_, Pid, _, _} <- supervisor:which_children(erlzk_conn_sup), is_pid(Pid)],
    flush().

%% every close of a connected session sends closeSession: wait for it, so that it cannot be
%% taken for the closeSession of a later connection
close(Pid) ->
    ok = erlzk:close(Pid),
    expect(close_session),
    flush().

close_unconnected(Pid) ->
    ok = erlzk:close(Pid),
    flush().

%% #state.socket of the connection (the 5th record field)
conn_socket(Pid) ->
    element(6, sys:get_state(Pid)).

free_port() ->
    {ok, Listen} = gen_tcp:listen(0, [{ip, {127, 0, 0, 1}}, {reuseaddr, true}]),
    {ok, Port} = inet:port(Listen),
    gen_tcp:close(Listen),
    Port.

expect_connect_request() ->
    {fake_zk, Handler, connect_request, Request} = expect(connect_request),
    {Handler, Request}.

expect(Event) ->
    receive
        {fake_zk, _, Event, _} = Msg -> Msg
    after ?WAIT ->
        erlang:error({timeout_waiting_for, Event, flush()})
    end.

expect_monitor(State, Port) ->
    receive
        {State, Host, Port} ->
            ?assertEqual({127, 0, 0, 1}, Host)
    after ?WAIT ->
        erlang:error({timeout_waiting_for, State, flush()})
    end.

assert_not_connected() ->
    receive
        {connected, _, _} = Msg -> erlang:error({unexpected, Msg});
        {fake_zk, _, connect_request, _} = Msg -> erlang:error({unexpected, Msg})
    after ?QUIET ->
        ok
    end.

flush() ->
    receive Msg -> [Msg | flush()] after 0 -> [] end.

%% A TCP relay to ServerPort for one connection; its listen socket closes after that, so
%% reconnects are refused at once. Suspend the relay to freeze the peer: with
%% {exit_on_close, false} its sockets stay open even when the client half-closes, like a
%% server that stopped answering.
start_relay(ServerPort) ->
    Parent = self(),
    Relay = spawn(fun() ->
        {ok, Listen} = gen_tcp:listen(0, [binary, {active, false}, {reuseaddr, true}, {exit_on_close, false},
                                          {ip, {127, 0, 0, 1}}]),
        {ok, Port} = inet:port(Listen),
        Parent ! {relay, self(), Port},
        {ok, Client} = gen_tcp:accept(Listen),
        gen_tcp:close(Listen),
        {ok, Server} = gen_tcp:connect({127, 0, 0, 1}, ServerPort, [binary, {active, true}, {exit_on_close, false}]),
        ok = inet:setopts(Client, [{active, true}]),
        relay_loop(Client, Server)
    end),
    receive {relay, Relay, Port} -> {Relay, Port} after ?WAIT -> erlang:error(relay_not_listening) end.

relay_loop(Client, Server) ->
    receive
        {tcp, Client, Data} -> gen_tcp:send(Server, Data), relay_loop(Client, Server);
        {tcp, Server, Data} -> gen_tcp:send(Client, Data), relay_loop(Client, Server);
        _ -> ok
    end.

%% ===================================================================
%% Fake ZooKeeper server
%% ===================================================================
%% Config: port (default: any free one) and mode:
%%   normal           answer everything
%%   close_on_connect close the connection on the connect request, without answering
%%   expire_resumes   answer a request to resume a session with session id 0 (expired)
%%   silent           (ssl) accept TCP, never answer the TLS handshake
start_server(Transport, Opts) ->
    start_server(Transport, Opts, #{}).

start_server(Transport, Opts, Config) ->
    Parent = self(),
    Server = spawn(fun() -> server_init(Parent, Transport, Opts, Config) end),
    receive
        {fake_zk, Server, listening, Port} -> {Server, Port}
    after ?WAIT ->
        erlang:error(fake_server_not_listening)
    end.

stop_server(Server) ->
    exit(Server, kill),
    flush().

server_init(Parent, Transport, Opts, Config) ->
    SocketOpts = [binary, {packet, 4}, {active, false}, {reuseaddr, true}, {ip, {127, 0, 0, 1}}],
    {ok, Listen} = Transport:listen(maps:get(port, Config, 0), SocketOpts ++ Opts),
    {ok, {_, Port}} = case Transport of
        gen_tcp -> inet:sockname(Listen);
        ssl     -> ssl:sockname(Listen)
    end,
    Parent ! {fake_zk, self(), listening, Port},
    accept_loop(Parent, Transport, Listen, maps:get(mode, Config, normal)).

accept_loop(Parent, gen_tcp, Listen, Mode) ->
    {ok, Socket} = gen_tcp:accept(Listen),
    start_handler(Parent, gen_tcp, Socket, Mode),
    accept_loop(Parent, gen_tcp, Listen, Mode);
accept_loop(Parent, ssl, Listen, silent) ->
    {ok, _TransportSocket} = ssl:transport_accept(Listen),
    accept_loop(Parent, ssl, Listen, silent);
accept_loop(Parent, ssl, Listen, Mode) ->
    {ok, TransportSocket} = ssl:transport_accept(Listen),
    case ssl:handshake(TransportSocket, ?WAIT) of
        {ok, Socket} ->
            start_handler(Parent, ssl, Socket, Mode);
        {error, Reason} ->
            Parent ! {fake_zk, self(), handshake_error, Reason}
    end,
    accept_loop(Parent, ssl, Listen, Mode).

start_handler(Parent, Transport, Socket, Mode) ->
    Handler = spawn(fun() ->
        receive go -> ok end,
        ok = setopts(Transport, Socket, [{active, true}]),
        handler_loop(Parent, Transport, Socket, Mode, connecting)
    end),
    ok = Transport:controlling_process(Socket, Handler),
    Handler ! go.

handler_loop(Parent, Transport, Socket, Mode, Phase) ->
    receive
        {Tag, Socket, Packet} when Tag =:= tcp; Tag =:= ssl ->
            case handle_packet(Parent, Transport, Socket, Mode, Phase, Packet) of
                closed -> ok;
                NewPhase -> handler_loop(Parent, Transport, Socket, Mode, NewPhase)
            end;
        {Tag, Socket} when Tag =:= tcp_closed; Tag =:= ssl_closed ->
            Parent ! {fake_zk, self(), closed, client};
        {Tag, Socket, Reason} when Tag =:= tcp_error; Tag =:= ssl_error ->
            Parent ! {fake_zk, self(), closed, Reason};
        close ->
            Transport:close(Socket),
            Parent ! {fake_zk, self(), closed, server}
    end.

handle_packet(Parent, Transport, Socket, Mode, connecting, Packet) ->
    <<_ProtocolVersion:32, LastZxid:64, Timeout:32, SessionId:64, PasswordLen:32,
      Password:PasswordLen/binary, _/binary>> = Packet,
    Parent ! {fake_zk, self(), connect_request,
              #{session_id => SessionId, password => Password, last_zxid => LastZxid, timeout => Timeout}},
    case {Mode, SessionId} of
        {close_on_connect, _} ->
            Transport:close(Socket),
            closed;
        {expire_resumes, SessionId} when SessionId =/= 0 ->
            ok = Transport:send(Socket, <<0:32, Timeout:32, 0:64, 16:32, 0:128>>),
            connected;
        {_, 0} ->
            connect_reply(Transport, Socket, Timeout, ?SESSION_ID, ?PASSWORD);
        {_, _} ->
            connect_reply(Transport, Socket, Timeout, SessionId, Password)
    end;
handle_packet(Parent, Transport, Socket, _Mode, connected, <<-2:32/signed, 11:32/signed>>) ->
    Parent ! {fake_zk, self(), ping, -2},
    ok = Transport:send(Socket, <<-2:32/signed, ?ZXID:64, 0:32>>),
    connected;
handle_packet(Parent, Transport, Socket, _Mode, connected, <<Xid:32/signed, -11:32/signed, _/binary>>) ->
    Parent ! {fake_zk, self(), close_session, Xid},
    Transport:send(Socket, <<Xid:32/signed, ?ZXID:64, 0:32>>),
    connected;
handle_packet(Parent, Transport, Socket, _Mode, connected, <<Xid:32/signed, Op:32/signed, _/binary>>) ->
    Parent ! {fake_zk, self(), request, Op},
    ok = Transport:send(Socket, <<Xid:32/signed, ?ZXID:64, -101:32/signed>>), % no_node
    connected.

connect_reply(Transport, Socket, Timeout, SessionId, Password) ->
    ok = Transport:send(Socket, <<0:32, Timeout:32, SessionId:64, (byte_size(Password)):32, Password/binary>>),
    connected.

setopts(gen_tcp, Socket, Opts) -> inet:setopts(Socket, Opts);
setopts(ssl, Socket, Opts) -> ssl:setopts(Socket, Opts).
