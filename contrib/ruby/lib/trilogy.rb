# frozen_string_literal: true

require "socket"
require "trilogy/version"
require "trilogy/error"
require "trilogy/result"
require "trilogy/cext"
require "trilogy/encoding"

class Trilogy
  IO_TIMEOUT_ERROR =
    if defined?(IO::TimeoutError)
      IO::TimeoutError
    else
      Class.new(StandardError)
    end
  private_constant :IO_TIMEOUT_ERROR

  def query(arg, deadline: nil)
    str = String.try_convert(arg) or raise TypeError, "no implicit conversion of #{arg.class} into String"
    str = str.dup if str.equal?(arg)
    str.freeze

    deadline = nil if deadline == Float::INFINITY

    str_encoding = str.encoding
    if @encoding != str_encoding && ::Encoding::BINARY != str_encoding && !(str.ascii_only? && @encoding.ascii_compatible?)
      raise ::Encoding::CompatibilityError, "Trilogy connection uses #{@encoding} but the query was provided in #{str_encoding}"
    end

    _query(str, deadline)
  end

  def ping(deadline: nil)
    deadline = nil if deadline == Float::INFINITY

    _ping(deadline)
  end

  def escape(arg)
    str = String.try_convert(arg) or raise TypeError, "no implicit conversion of #{arg.class} into String"
    if @encoding != str.encoding && !(str.ascii_only? && @encoding.ascii_compatible?) && str.encoding != ::Encoding::ASCII_8BIT
      str = str.encode(@encoding)
    end
    _escape(str)
  end

  module Synchronization
    def initialize(...)
      @mutex = Mutex.new
      super
    end

    NEVER = { Object => :never }.freeze
    IMMEDIATE = { Object => :immediate }.freeze

    synchronized_methods = Trilogy.public_instance_methods(false) - %i(closed? server_version)
    source = synchronized_methods.flat_map do |method|
      [
        "def #{method}(...)",
          "Thread.handle_interrupt(NEVER) do",
            "raise SynchronizationError unless @mutex.try_lock",
            "begin",
              "Thread.handle_interrupt(IMMEDIATE) do",
                "super",
              "end",
            "ensure",
              "@mutex.unlock",
            "end",
          "end",
        "end",
      ]
    end
    class_eval(source.join(";"), __FILE__, __LINE__)
  end

  prepend(Synchronization)

  attr_reader :encoding

  def initialize(options = {})
    options[:port] = options[:port].to_i if options[:port]
    options[:connect_timeout] = Float(options[:connect_timeout]) if options[:connect_timeout].is_a?(String)
    options[:read_timeout] = Float(options[:read_timeout]) if options[:read_timeout].is_a?(String)
    options[:write_timeout] = Float(options[:write_timeout]) if options[:write_timeout].is_a?(String)
    mysql_encoding = options[:encoding] || "utf8mb4"
    @encoding = Trilogy::Encoding.find(mysql_encoding)
    charset = Trilogy::Encoding.charset(mysql_encoding)
    @connection_options = options
    @connected_host = nil

    socket = nil
    begin
      if host = options[:host]
        port = options[:port] || 3306
        connect_timeout = options.fetch(:connect_timeout, 5) || options[:write_timeout]

        socket = new_tcp_socket(host, port, connect_timeout)

        socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)

        if keepalive_enabled = options[:keepalive_enabled]
          keepalive_idle = options[:keepalive_idle]
          keepalive_interval = options[:keepalive_interval]
          keepalive_count = options[:keepalive_count]

          socket.setsockopt(Socket::SOL_SOCKET, Socket::SO_KEEPALIVE, true)

          if keepalive_idle > 0 && defined?(Socket::TCP_KEEPIDLE)
            socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPIDLE, keepalive_idle)
          end
          if keepalive_interval > 0 && defined?(Socket::TCP_KEEPINTVL)
            socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPINTVL, keepalive_interval)
          end
          if keepalive_count > 0 && defined?(Socket::TCP_KEEPCNT)
            socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_KEEPCNT, keepalive_count)
          end
        end
      else
        path = options[:socket] ||= "/tmp/mysql.sock"
        socket = UNIXSocket.new(path)
      end
    rescue Errno::ETIMEDOUT, IO_TIMEOUT_ERROR => e
      raise Trilogy::TimeoutError, e.message
    rescue SocketError => e
      connection_str = host ? "#{host}:#{port}" : path
      raise Trilogy::BaseConnectionError, "unable to connect to \"#{connection_str}\": #{e.message}"
    rescue => e
      if e.respond_to?(:errno)
        raise Trilogy::SyscallError.from_errno(e.errno, e.message)
      else
        raise
      end
    end

    _connect(socket, @encoding, charset, options)
  ensure
    # Socket's fd will be dup'd in C
    socket&.close
  end

  def connection_options
    @connection_options.dup.freeze
  end

  def in_transaction?
    (server_status & SERVER_STATUS_IN_TRANS) != 0
  end

  def server_info
    version_str = server_version

    if /\A(\d+)\.(\d+)\.(\d+)/ =~ version_str
      version_num = ($1.to_i * 10000) + ($2.to_i * 100) + $3.to_i
    end

    { :version => version_str, :id => version_num }
  end

  def connected_host
    @connected_host ||= query_with_flags("select @@hostname", query_flags | QUERY_FLAGS_FLATTEN_ROWS).rows.first
  end

  def query_with_flags(sql, flags, deadline: nil)
    old_flags = query_flags
    self.query_flags = flags

    query(sql, deadline: deadline)
  ensure
    self.query_flags = old_flags
  end

  private

  if RUBY_VERSION >= "4"
    def new_tcp_socket(host, port, timeout)
      # open_timeout is resolv + connect
      TCPSocket.new(host, port, open_timeout: timeout)
    end
  elsif RUBY_VERSION >= "3.4"
    def new_tcp_socket(host, port, timeout)
      TCPSocket.new(host, port, connect_timeout: timeout, resolv_timeout: timeout)
    end
  else
    def new_tcp_socket(host, port, timeout)
      TCPSocket.new(host, port, connect_timeout: timeout)
    end
  end
end
