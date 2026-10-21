# SimHttp - Rust web server (aka TRWS)
## Purpose
It is a web server for personal Rust/Swift/PHP web applications. It supports servicing files and executing 
 [CGI](https://www.rfc-editor.org/rfc/rfc3875) scripts.

## History
I've implemented TJWS back in 1999. It has a purpose to run and debug Java web applications. 
However the interest to Java dropped recent years, so I decided to implement a similar purpose server in Rust.

TRWS - is a successor of TJWS, but instead of servlets it runs CGI web applications that can be written in
any language including Rust. It also supports websocket endpoints. They are applications supporting an OS piping mechanism.
Such approach is more beneficial than offered by other
Rust web servers, because doesn't require to rebuild the entire server at every serviced app change. 

Obviously SimHttp is CI/CD friendly.

A CGI Rust app can run as in CLI mode as in a web mode without any change.

The server is perfectly suitable for an embedded development. You can deploy it on an embedded platform. CGI endpoints can be
developed in C, Swift, Rust, PHP and so on.

## Building
A [RustBee](https://github.com/vernisaz/rust_bee) script file is provided to build the server. There are 5 dependencies from the
micro libraries (crate) pool. The repositories should be cloned and corresponding
crates built first.

- [scripts](https://github.com/vernisaz/simscript) it's only scripts required to build crates below
- [RightSlash](https://github.com/vernisaz/right_slash)
- [SimJSON](https://github.com/vernisaz/simjson)
- [SimThreadPool](https://github.com/vernisaz/simtpool)
- [SimCLI](https://github.com/vernisaz/simcli)
- [SimWeb](https://github.com/vernisaz/simweb) -> requires [SimTime](https://github.com/vernisaz/simtime)


The directory where all `rlib` resides has to be specified in `crate_dir` variable of
[bee.7b](https://github.com/vernisaz/simhttp/blob/master/bee.7b) script. 
It has to exist before building crates and the server.

The following directories structure is expected to build the server
```
├─projects┐
│   ┌─────┘
│   ....
│   ├─simscript
│   ├─crates
│   ├─simhttp
│   ├─right_slash
│   ├─simjson
│   ├─simtpool
│   ├─simweb
│   ├─simcli
│   ├─simtime
│   ├─side┐ (optional)
│      ┌──┘
│      ├─libdeflate
│      ├─libdeflater
│   .....
....
```

The server is built by executing _rb_ in its repository.

**Note** that starting from version *1.31*, **Simple HTTP** can support `gzip` content encodig. It can be also used with `chunked`
transfer encoding when it has one chunk.
You need to checkout 3rd party repositories for the feature, and build the compressor crate as described
[here](https://github.com/vernisaz/simple_rust_zip/blob/master/libdeflate/bee.7b).
And then set `gzip` variable of [bee.7b](./bee.7b) to `true` (default value), when build the server.

## Configuration
One JSON file is used for configuring the server. The file has to be in the current working directory the server ran from.
An example of [env.conf](https://github.com/vernisaz/simhttp/blob/master/env.conf) file is a self describing. Specify a current
working directory in a `.service` script, when you launch the server as a service. 
The same executable of the server can be used for multiple configurations. Obviously the listening port or/and the binding
address have to be different in the configurations.

| JSON attribute | Type | Purpose | Default |
| ------------- | -------- | ------------- | ------------- |
| bind | string | bind address, `0.0.0.0` for any | none |
| port | number | listen port | none |
| threads | number | number threads in the server thread pool | none |
| no terminal | bool | do not use any terminal out | false |
| keep_alive_secs | number | keep a connection alive in seconds, 0 - one time use | 10 |
| max_requests_per_connection | number | max requests in a keep alive connection, 0 - no limit | 0 |
| ping_interval_mins | number | ping in minutes of a websocket connection, 0 - no ping | 30 |
| max_chunk_size_kilo | number | max chunk size in kilobytes (0 no chunks, the complete load is in the memory)  | 0 |
| max_response_size_kilo | number | max response size in kilobytes (0 no limit) | 0 |
| max_request_size_kilo | number | max request size in kilobytes (0 no limit) | 0 |

### Few notes about *mapping* entries
| Mapping JSON attribute | Purpose | Default | Type |
|------------|-----------|-------------|--------|
| path | Web path of the entry | none | string |
| CGI | The entry is processed as CGI script | false | bool |
| translated | An actual local file system path, can be relative to the server starting directory | none | string |
| WS-CGI | An entry is considered as Websocket endpoint, translated path must point an actual executable | false | bool |
| ext | CGI script extension which will be processed by a specified engine | none | string |
| engine | Used with `ext` and specifies an engine program, can be a path or just an engine name when can be found in PATH | none | string |
| options | An array of env variables set when CGI is executing, a pseudo value `$IP` is replaced by local IP, and `$SCRIPT_FILE` by a path to the script | none | array |
| headerless | It tells that CGI doesn't produce any headers and the server should take care of them | false | bool |

### Support of secure connections
Currently the server doesn't support direct SSL/TLS connections. Use any reverse proxies like Nginx, Caddy, or Traefik for that.
It gives also benefits to run the server from a regular user account.

The limitation of not supporting SSL/TLS can be reconsidered in the future.

## Running
Just launch **simhttp**. If `no terminal` set to `true', then press 'q' for stop. (See a note in the [issues](https://github.com/vernisaz/simhttp/blob/master/issues.md).)
Use 'kill' to stop the server in all other cases.

If you run _simhttp_ in a *SSH* session and want to keep it running after the session gets closed, then use -
`"no terminal": true` property in the configuration file and launch it with ending `&`. The server will be less verbose in the case.

> ./simhttp & disown

Use `disown` to keep the server running after SSH session was disconnected.
If you still want to see an occasional server output to
a console, set `"no terminal": false`, and then run it using _nohup_ utility as:

> nohup simhttp &

or as an alternative, run

> screen

and then,

- Run _simhttp_: within the screen session.
- Detach the screen session: Press Ctrl-A then Ctrl-D.
- Log out: of the SSH session.
- Reattach the screen session: later:

> screen -r

*tmux* can be also used similarly to the _screen_.

Finally, you can run **simhttp** in a separate session using:

> setsid ./simhttp

and its output will be discarded unless you redirect it to some file or null, like `> /dev/null 2>&1`.

[bee.7b](./bee.7b) contains details how to run it in the background under Windows. A script with launching **simhttp** 
in background will be generated by running `rb package`.

## Service
You can also run the server as a service on Windows, Linux, BSD, and Mac.

How it can be done on Linux, is described in [the document](https://github.com/vernisaz/simcom/blob/master/doc/PIs.md#run-simhttp-as-a-service).

Regarding Windows, use a service wrapper, or update my service C code from [there](https://github.com/drogatkin/TJWS2/blob/master/1.x/win-service/servservice.cpp) to Rust.

Mac service should look similar to FreeBSD and I will document that after purchasing Neo.


## Websocket
The server provides a limited support of WebSocket protocol as WS-CGI. Only UTF-8 string packets are supported. There is no websocket packet boundary 
on level the server. So you may introduce own packet boundary mechanism on tops of websocket packets. Note, the packets separation you need to implement
as a business layer, and you can call it as a sub-protocols of websocket. However a support
of it relays on your implementation. 

## Popular CGI scripts
How to use such CGI scripts, as _php\_cgi_, is described [there](https://github.com/vernisaz/simcom/blob/master/doc/PIs.md#installing-php-and-integrating-with-simhttp).

How to set a default time zone for PHP? Locate *php.ini* first. Prepare a simple *.php* file for that as
```php
<?php 
phpinfo(); 
?>
```
and safe it under phpinfo.php. Run the file using a browser and then use the *php.ini* location edit it:

> sudo nano php_ini_location

Search for `date.timezone` (Ctrl+W), uncomment the line and set the desired timezone. Save *.ini* file.

## How to compare it other Rust webservers
There are plenty of Rust webservers, however this one has one feature making it standing apart. _TRWS_ can be extended by CGI scripts
and CGI websocket endpoints. It doesn't require to rebuild the server for every application. For example, I implemented
[TOTP](https://github.com/vernisaz/simtotp) with web interface,
I couldn't do without _SimHTTP_. SimHTTP is decoupled from deployed Rust applications, and you can deploy them without any change
of the server and even dynamically.

## Status
Current version is SimHTTP/1.31b85. It's a beta version.
