package com.deployshield.project;

import com.deployshield.common.BadRequestException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.net.Socket;
import java.net.URL;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.List;
import java.util.Map;
import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManager;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import org.eclipse.jgit.transport.http.HttpConnection;
import org.eclipse.jgit.transport.http.HttpConnectionFactory;

/**
 * Custom JGit {@link HttpConnectionFactory} that enforces SSRF protections at connection time:
 * <ul>
 *   <li>Only HTTPS to allowlisted hosts on port 443 (proxies ignored/rejected).</li>
 *   <li>Resolves DNS once, validates every IPv4/IPv6 address, and pins the socket directly to the validated IP
 *       with SNI and HTTPS hostname verification to prevent DNS rebinding.</li>
 *   <li>Disables automatic redirects and validates any redirect Location header against the allowlist.</li>
 * </ul>
 */
public class SsrfGuardedHttpConnectionFactory implements HttpConnectionFactory {

    private final GitUrlAndSsrfValidator validator;
    private final int maxRedirects;

    public SsrfGuardedHttpConnectionFactory(GitUrlAndSsrfValidator validator, int maxRedirects) {
        this.validator = validator;
        this.maxRedirects = maxRedirects;
    }

    @Override
    public HttpConnection create(URL url) throws IOException {
        return create(url, Proxy.NO_PROXY);
    }

    @Override
    public HttpConnection create(URL url, Proxy proxy) throws IOException {
        if (proxy != null && proxy.type() != Proxy.Type.DIRECT) {
            throw new IOException("External HTTP proxies are disabled for SSRF-guarded repository imports.");
        }
        try {
            validator.validateRedirectTarget(url.toExternalForm());
        } catch (BadRequestException ex) {
            throw new IOException(ex.getMessage(), ex);
        }

        String host = validator.normalizeAndVerifyAllowedHost(url.getHost());
        List<InetAddress> validatedAddresses = validator.resolveAndValidatePublicAddresses(host);
        InetAddress pinnedAddress = validatedAddresses.get(0);

        HttpsURLConnection conn = (HttpsURLConnection) url.openConnection(Proxy.NO_PROXY);
        conn.setInstanceFollowRedirects(false);
        conn.setSSLSocketFactory(new PinnedAddressSslSocketFactory(
                host, pinnedAddress, HttpsURLConnection.getDefaultSSLSocketFactory()
        ));
        conn.setHostnameVerifier(HttpsURLConnection.getDefaultHostnameVerifier());

        return new GuardedHttpConnection(conn, validator, maxRedirects, host, pinnedAddress);
    }

    private static final class PinnedAddressSslSocketFactory extends SSLSocketFactory {

        private final String expectedHost;
        private final InetAddress pinnedAddress;
        private final SSLSocketFactory delegate;

        private PinnedAddressSslSocketFactory(
                String expectedHost,
                InetAddress pinnedAddress,
                SSLSocketFactory delegate
        ) {
            this.expectedHost = expectedHost;
            this.pinnedAddress = pinnedAddress;
            this.delegate = delegate;
        }

        @Override
        public String[] getDefaultCipherSuites() {
            return delegate.getDefaultCipherSuites();
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return delegate.getSupportedCipherSuites();
        }

        @Override
        public Socket createSocket() throws IOException {
            return configure((SSLSocket) delegate.createSocket());
        }

        @Override
        public Socket createSocket(Socket s, String host, int port, boolean autoClose) throws IOException {
            verifyHost(host);
            return configure((SSLSocket) delegate.createSocket(s, expectedHost, port, autoClose));
        }

        @Override
        public Socket createSocket(String host, int port) throws IOException {
            verifyHost(host);
            SSLSocket sock = (SSLSocket) delegate.createSocket();
            sock.connect(new InetSocketAddress(pinnedAddress, port));
            return configure(sock);
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
            verifyHost(host);
            SSLSocket sock = (SSLSocket) delegate.createSocket();
            sock.bind(new InetSocketAddress(localHost, localPort));
            sock.connect(new InetSocketAddress(pinnedAddress, port));
            return configure(sock);
        }

        @Override
        public Socket createSocket(InetAddress host, int port) throws IOException {
            if (!pinnedAddress.equals(host)) {
                throw new IOException("Connection target does not match pinned validated address.");
            }
            SSLSocket sock = (SSLSocket) delegate.createSocket();
            sock.connect(new InetSocketAddress(pinnedAddress, port));
            return configure(sock);
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort)
                throws IOException {
            if (!pinnedAddress.equals(address)) {
                throw new IOException("Connection target does not match pinned validated address.");
            }
            SSLSocket sock = (SSLSocket) delegate.createSocket();
            sock.bind(new InetSocketAddress(localAddress, localPort));
            sock.connect(new InetSocketAddress(pinnedAddress, port));
            return configure(sock);
        }

        private void verifyHost(String host) throws IOException {
            if (!expectedHost.equalsIgnoreCase(host)) {
                throw new IOException("Unexpected socket host: " + host);
            }
        }

        private SSLSocket configure(SSLSocket socket) {
            SSLParameters params = socket.getSSLParameters();
            params.setEndpointIdentificationAlgorithm("HTTPS");
            params.setServerNames(List.of(new SNIHostName(expectedHost)));
            socket.setSSLParameters(params);
            return socket;
        }
    }

    private static final class GuardedHttpConnection implements HttpConnection {

        private final HttpsURLConnection conn;
        private final GitUrlAndSsrfValidator validator;
        private final int maxRedirects;
        private final String host;
        private final InetAddress pinnedAddress;
        private int redirectChecks;

        private GuardedHttpConnection(
                HttpsURLConnection conn,
                GitUrlAndSsrfValidator validator,
                int maxRedirects,
                String host,
                InetAddress pinnedAddress
        ) {
            this.conn = conn;
            this.validator = validator;
            this.maxRedirects = maxRedirects;
            this.host = host;
            this.pinnedAddress = pinnedAddress;
        }

        @Override
        public int getResponseCode() throws IOException {
            int status = conn.getResponseCode();
            if (status >= 300 && status < 400) {
                redirectChecks++;
                if (redirectChecks > maxRedirects) {
                    throw new IOException("Exceeded maximum allowed HTTP redirects (" + maxRedirects + ").");
                }
                String location = conn.getHeaderField("Location");
                try {
                    validator.validateRedirectTarget(location);
                } catch (BadRequestException ex) {
                    throw new IOException(ex.getMessage(), ex);
                }
            }
            return status;
        }

        @Override
        public URL getURL() {
            return conn.getURL();
        }

        @Override
        public String getResponseMessage() throws IOException {
            return conn.getResponseMessage();
        }

        @Override
        public Map<String, List<String>> getHeaderFields() {
            return conn.getHeaderFields();
        }

        @Override
        public void setRequestProperty(String key, String value) {
            conn.setRequestProperty(key, value);
        }

        @Override
        public void setRequestMethod(String method) throws java.net.ProtocolException {
            conn.setRequestMethod(method);
        }

        @Override
        public void setUseCaches(boolean usecaches) {
            conn.setUseCaches(usecaches);
        }

        @Override
        public void setConnectTimeout(int timeout) {
            conn.setConnectTimeout(timeout);
        }

        @Override
        public void setReadTimeout(int timeout) {
            conn.setReadTimeout(timeout);
        }

        @Override
        public String getContentType() {
            return conn.getContentType();
        }

        @Override
        public InputStream getInputStream() throws IOException {
            return conn.getInputStream();
        }

        @Override
        public String getHeaderField(String name) {
            return conn.getHeaderField(name);
        }

        @Override
        public List<String> getHeaderFields(String name) {
            return conn.getHeaderFields().getOrDefault(name, List.of());
        }

        @Override
        public int getContentLength() {
            return conn.getContentLength();
        }

        @Override
        public void setInstanceFollowRedirects(boolean followRedirects) {
            // Never allow implicit JDK redirects; redirects must go through JGit + SSRF validator.
            conn.setInstanceFollowRedirects(false);
        }

        @Override
        public void setDoOutput(boolean dooutput) {
            conn.setDoOutput(dooutput);
        }

        @Override
        public void setFixedLengthStreamingMode(int contentLength) {
            conn.setFixedLengthStreamingMode(contentLength);
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            return conn.getOutputStream();
        }

        @Override
        public void setChunkedStreamingMode(int chunklen) {
            conn.setChunkedStreamingMode(chunklen);
        }

        @Override
        public String getRequestMethod() {
            return conn.getRequestMethod();
        }

        @Override
        public boolean usingProxy() {
            return false;
        }

        @Override
        public void connect() throws IOException {
            conn.connect();
        }

        @Override
        public void configure(KeyManager[] km, TrustManager[] tm, SecureRandom random)
                throws NoSuchAlgorithmException, KeyManagementException {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(km, tm, random);
            conn.setSSLSocketFactory(new PinnedAddressSslSocketFactory(host, pinnedAddress, ctx.getSocketFactory()));
        }

        @Override
        public void setHostnameVerifier(HostnameVerifier hostnameverifier) {
            conn.setHostnameVerifier(hostnameverifier);
        }
    }
}
