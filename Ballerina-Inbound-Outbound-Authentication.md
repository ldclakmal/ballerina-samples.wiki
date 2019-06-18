# Ballerina Inbound/Outbound Authentication

1. Ballerina Inbound Authentication
2. Ballerina Outbound Authentication


## 1. Ballerina Inbound Authentication

### Inbound Auth Provider
> `ballerina/auth`

```ballerina
# Represents the inbound auth provider. Any type of implementation, such as LDAP, JDBC, file-based, etc.
# should be object-wise similar.
public type InboundAuthProvider abstract object {

    # Authenticate with credential value passed.
    #
    # + credential - Credential value
    # + return - True if authentication is a success, else false or `error` occurred
    public function authenticate(string credential) returns boolean|error;
};
```

### Inbound Auth Handler
> `ballerina/http`

```ballerina
# Representation of inbound authentication handler for HTTP traffic.
public type InboundAuthHandler abstract object {

    # Checks if the request can be authenticated with the relevant `InboundAuthHandler` implementation.
    #
    # + req - `Request` instance
    # + return - `true` if can be authenticated, else `false`
    public function canHandle(Request req) returns boolean;

    # Tries to authenticate the request with the relevant `InboundAuthHandler` implementation.
    #
    # + req - `Request` instance
    # + return - `true` if authenticated successfully, else `false` or, `error` in case of errors
    public function handle(Request req) returns boolean|error;
};
```

#### Implementations

1. Basic Auth
2. JWT Auth
3. LDAP Auth
4. OAuth2

##### 1. Basic Auth

```ballerina
public type InboundBasicAuthProvider object {

    *InboundAuthProvider;

    public BasicAuthConfig basicAuthConfig;

    public function __init(BasicAuthConfig basicAuthConfig) {
        self.basicAuthConfig = basicAuthConfig;
    }

    public function authenticate(string credential) returns boolean|error {

    }
};

public type BasicAuthConfig record {|
    string tableName = CONFIG_USER_SECTION;
|};
```

###### Sample

```ballerina
import ballerina/auth;
import ballerina/http;

auth:InboundBasicAuthProvider basicAuthProvider = new({});
http:BasicAuthHandler basicAuthHandler= new(basicAuthProvider);

listener http:Listener listenerEP = new(9090, config = {
    auth: {
        authHandlers: [basicAuthHandler]
    }
});
```

##### 2. JWT Auth

```ballerina
public type InboundJwtAuthProvider object {

    *auth:InboundAuthProvider;

    public JwtValidatorConfig jwtValidatorConfig;

    public function __init(JwtValidatorConfig jwtValidatorConfig) {
        self.jwtValidatorConfig = jwtValidatorConfig;
    }

    public function authenticate(string credential) returns boolean|error {
        
    }
};

public type JwtValidatorConfig record {|
    string issuer?;
    string[] audience?;
    int clockSkew = 0;
    crypto:TrustStore trustStore?;
    string certificateAlias?;
    boolean validateCertificate?;
    cache:Cache jwtCache = new(capacity = 1000);
|};
```

###### Sample

```ballerina
import ballerina/http;
import ballerina/jwt;

jwt:InboundJwtAuthProvider jwtAuthProvider = new({
    issuer: "example",
    audience: ["ballerina"],
    certificateAlias: "ballerina",
    trustStore: {
        path: "${ballerina.home}/bre/security/ballerinaTruststore.p12",
        password: "ballerina"
    }
});
http:BearerAuthHandler jwtAuthHandler = new(jwtAuthProvider);

listener http:Listener listenerEP = new(9090, config = {
    auth: {
        authHandlers: [jwtAuthHandler]
    }
});
```

##### 3. LDAP Auth

```ballerina
public type InboundLdapAuthProvider object {

    *auth:InboundAuthProvider;

    public LdapConnectionConfig ldapConnectionConfig;
    public string instanceId;

    public function __init(LdapConnectionConfig ldapConnectionConfig, string instanceId) {
        self.ldapConnectionConfig = ldapConnectionConfig;
        self.instanceId = instanceId;
        initLdapConnectionContext(self, instanceId);
    }

    public function authenticate(string credential) returns boolean|error {

    }
};

public type LdapConnectionConfig record {|
    string domainName;
    string connectionURL;
    string connectionName;
    string connectionPassword;
    string userSearchBase;
    string userEntryObjectClass;
    string userNameAttribute;
    string userNameSearchFilter;
    string userNameListFilter;
    string[] groupSearchBase;
    string groupEntryObjectClass;
    string groupNameAttribute;
    string groupNameSearchFilter;
    string groupNameListFilter;
    string membershipAttribute;
    boolean userRolesCacheEnabled = false;
    boolean connectionPoolingEnabled = true;
    int ldapConnectionTimeout = 5000;
    int readTimeout = 60000;
    int retryAttempts = 0;
    SecureClientSocket? secureClientSocket = ();
|};
```

###### Sample

```ballerina
import ballerina/http;
import ballerina/ldap;

ldap:LdapConnectionConfig ldapConfig = {
    domainName: "ballerina.io",
    connectionURL: "ldap://localhost:9389",
    connectionName: "uid=admin,ou=system",
    connectionPassword: "secret",
    userSearchBase: "ou=Users,dc=ballerina,dc=io",
    userEntryObjectClass: "identityPerson",
    userNameAttribute: "uid",
    userNameSearchFilter: "(&(objectClass=person)(uid=?))",
    userNameListFilter: "(objectClass=person)",
    groupSearchBase: ["ou=Groups,dc=ballerina,dc=io"],
    groupEntryObjectClass: "groupOfNames",
    groupNameAttribute: "cn",
    groupNameSearchFilter: "(&(objectClass=groupOfNames)(cn=?))",
    groupNameListFilter: "(objectClass=groupOfNames)",
    membershipAttribute: "member",
    userRolesCacheEnabled: true,
    connectionPoolingEnabled: false,
    ldapConnectionTimeout: 5000,
    readTimeout: 60000,
    retryAttempts: 3
};

ldap:InboundLdapAuthProvider ldapAuthProvider = new(ldapConfig, "ldap");
http:BasicAuthHandler ldapAuthHandler = new(ldapAuthProvider);

listener http:Listener ep = new(9090, config = {
    auth: {
        authHandlers: [ldapAuthHandler]
    }
});
```

***

## 2. Ballerina Outbound Authentication

### Outbound Auth Provider
> `ballerina/auth`

```ballerina
# Represents the outbound auth provider. Any type of implementation, such as JWT, OAuth2 should be object-wise similar
# to `OutboundAuthProvider` object.
public type OutboundAuthProvider abstract object {

    # Generates token for the outbound request.
    #
    # + return - String token, or `error` occurred when generating token
    public function generateToken() returns string|error;

    # Inspect the incoming data and generate the token as needed.
    #
    # + data - Map of data which is extracted from the HTTP response
    # + return - String token, or `error` occurred when generating token or `()` if nothing to be returned
    public function inspect(map<anydata> data) returns string|error?;
};
```

### Outbound Auth Handler
> `ballerina/http`

```ballerina
# Representation of outbound authentication handler for HTTP traffic.
public type OutboundAuthHandler abstract object {

    # Prepare the request with the relevant authentication requirments.
    #
    # + req - `Request` instance
    # + return - Updated `Request` instance or `error` in case of errors
    public function prepare(Request req) returns Request|error;

    # Inspect the request, response and evaluate what to be done.
    #
    # req - `Request` instance
    # resp - `Response` instance
    # + return - Updated `Request` instance or `error` in case of errors or `()` if nothing to be done
    public function inspect(Request req, Response resp) returns Request|error?;
};
```
