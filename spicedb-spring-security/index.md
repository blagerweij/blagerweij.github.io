---
layout: default
title: Instance-level security in Spring Boot with SpiceDB
---

# Instance-level security in Spring Boot with SpiceDB

*Protect every controller method with one annotation, and let a Zanzibar-style authorization service decide who may touch which record.*

## The problem: "authenticated" is not "authorized"

Most Spring Boot applications start out with role-based access control (RBAC):

```java
@PreAuthorize("hasRole('ADMIN')")
public void deleteBook(Long bookId) { ... }
```

That answers *"what kind of user is this?"* It does not answer the question that matters in a multi-tenant system:

> **Can *this* user perform *this* action on *this* record?**

Roles cannot tell Jane's library from Mary's library. So teams bolt on checks by hand: `WHERE tenant_id = ?` in a repository, an `if (!book.getOwner().equals(user))` in a service, a forgotten check in a new endpoint. The result is the number one entry in the OWASP Top 10, **A01: Broken Access Control**: users reading or modifying data that is not theirs, privilege escalation, and the privacy and regulatory fallout that follows.

The failure mode is always the same. The rules are scattered through the code, they are re-implemented per endpoint, and nobody can answer "who can see this record?" without reading every service.

What we want instead:

* **Declarative**: the rule sits next to the endpoint as an annotation.
* **Per instance**: it checks the actual record id, not just a role.
* **Centralised**: the rules live in one model, not in forty `if` statements.
* **Fast and reliable**: it is called on every request, so it must scale.

## Google Zanzibar and relationship-based access control

Google faced this problem for Drive, YouTube and Photos and published the answer in the [Zanzibar paper](https://research.google/pubs/zanzibar-googles-consistent-global-authorization-system/): a dedicated authorization service that stores **relationships** and answers permission checks with low latency.

The model is called ReBAC (relationship-based access control). Everything is a *relation tuple*:

```
namespace:object#relation@subject
```

| Tuple | Meaning |
|---|---|
| `document:readme#owner@user:456` | user 456 is the owner of document `readme` |
| `group:1#manager@group:leaders#member` | any member of group `leaders` is manager of group 1 |

You never store "Jane can view README". You store *facts* (Jane is a member of the Sales group, the Sales group may view the folder, the document is in the folder) and let the service **derive** permissions by walking the graph.

Several open-source implementations exist: [SpiceDB](https://authzed.com/spicedb) (AuthZed), Ory Keto, OpenFGA (Okta), Permify and others. This post uses SpiceDB, which has a Java gRPC client and a nice playground at [play.authzed.com](https://play.authzed.com).

## The example domain

The demo is a library application:

* A **library** can have a parent library (Global Corp → Euro Books → NL Boek).
* Libraries have **admins** and **members**.
* **Authors** write **books**; each book sits in a library.

Who may do what?

* Library admins manage their library **and every library below it**.
* Members and admins can view books of their library, and of the libraries beneath.
* An author can always view and manage their own books.
* Members can borrow, but admins cannot (a deliberately silly rule, to show subtraction).

## Step 1: Model it as a SpiceDB schema

```zed
definition user {}

definition library {
    relation member: user
    relation admin: user
    relation parent: library

    permission view   = member + admin + parent->view
    permission manage = admin + parent->manage
}

definition author {
    relation user: user

    permission manage = user
    permission view   = user
}

definition book {
    relation library: library
    relation author: author

    permission view   = author->manage + library->view
    permission update = author->manage + library->manage
    permission delete = update
    permission borrow = library->member - library->manage
}
```

Read it like this:

* A `relation` is data you write (who is related to what).
* A `permission` is an expression SpiceDB evaluates. `+` is union, `-` is exclusion, and `parent->view` means "follow the `parent` relation and check `view` there".

The hierarchy is one line: `permission manage = admin + parent->manage`. No recursive SQL, no tree-walking in Java.

And the data:

```
library:nl_boek#parent@library:euro_books
library:euro_books#parent@library:global_corp
library:global_corp#admin@user:john
book:the_hobbit#library@library:nl_boek
```

Ask SpiceDB whether John may manage the NL Boek library and it follows `nl_boek → euro_books → global_corp`, finds John as admin, and says yes. You can try this with the `zed` CLI:

```
zed permission check library:nl_boek manage user:john --explain
```

## Step 2: Spring Security already has the hook

Spring Security has had instance-level checks for years, and most people never use them. The `hasPermission` expression delegates to a `PermissionEvaluator`:

```java
public interface PermissionEvaluator {
    boolean hasPermission(Authentication authentication,
                          Object targetDomainObject, Object permission);

    boolean hasPermission(Authentication authentication,
                          Serializable targetId, String targetType, Object permission);
}
```

The second method is exactly the shape of a Zanzibar check: *subject* (the authentication), *resource* (type + id) and *permission*. So the whole integration is one class that translates one into the other.

## Step 3: A thin SpiceDB client

Dependencies (Spring Boot 3, Java 21):

```groovy
implementation 'org.springframework.boot:spring-boot-starter-security'
implementation 'org.springframework.boot:spring-boot-starter-oauth2-resource-server'
implementation 'com.authzed.api:authzed:0.5.0'
implementation 'io.grpc:grpc-protobuf:1.55.1'
implementation 'io.grpc:grpc-stub:1.55.1'
```

I wrap SpiceDB behind a small interface so the rest of the code never sees protobuf:

```java
public interface ZanzibarClient {
    String addRelation(String resourceType, Object resourceId, String relation,
                       String subjectType, Object subjectId);

    boolean checkPermission(Authentication authentication,
                            String resourceType, Object resourceId, String permission);

    Set<String> getAllowedResources(String resourceType, String permission);
}
```

The implementation is a gRPC call. The important one is `checkPermission`:

```java
public boolean checkPermission(String resourceType, Object resourceId, String permission,
                               String subjectType, Object subjectId) {
    var request = PermissionService.CheckPermissionRequest.newBuilder()
        .setConsistency(PermissionService.Consistency.newBuilder().setMinimizeLatency(true))
        .setResource(ObjectReference.newBuilder()
            .setObjectType(resourceType).setObjectId(resourceId.toString()))
        .setSubject(SubjectReference.newBuilder().setObject(
            ObjectReference.newBuilder()
                .setObjectType(subjectType).setObjectId(subjectId.toString())))
        .setPermission(permission)
        .build();

    return permissionsService.checkPermission(request).getPermissionship()
            == Permissionship.PERMISSIONSHIP_HAS_PERMISSION;
}

public boolean checkPermission(Authentication authentication, String resourceType,
                               Object resourceId, String permission) {
    // the subject is whoever Spring Security says is logged in
    return checkPermission(resourceType, resourceId, permission, "user", authentication.getName());
}
```

The channel is built from a few properties (`spicedb.host`, `spicedb.token`, `spicedb.use-ssl`) bound to a record with `@ConfigurationProperties`. Use TLS and a real pre-shared key outside your laptop.

> **Subject identity matters.** `authentication.getName()` is the subject you check against, so it must be the same stable identifier you used when writing relations (for a JWT it is the `sub` claim by default). Pick one identifier and use it everywhere.

## Step 4: Plug it into Spring Security

The evaluator is a few lines. It only supports the id + type variant, because a Zanzibar check needs a type and an id; passing a loaded entity would tell us neither reliably:

```java
@Component
@RequiredArgsConstructor
public class ZanzibarPermissionEvaluator implements PermissionEvaluator {
    private final ZanzibarClient zanzibarClient;

    @Override
    public boolean hasPermission(Authentication authentication, Object target, Object permission) {
        throw new IllegalArgumentException("Permission check not supported without namespace");
    }

    @Override
    public boolean hasPermission(Authentication authentication, Serializable targetId,
                                 String targetType, Object permission) {
        return zanzibarClient.checkPermission(authentication, targetType,
                                              targetId.toString(), permission.toString());
    }
}
```

Failing loudly in the unsupported variant is deliberate. `hasPermission` returning `false` for a misuse looks like a normal denial and hides bugs.

Then register it with method security and make the app a stateless JWT resource server:

```java
@Configuration
@EnableMethodSecurity
@EnableWebSecurity
public class SecurityConfiguration {

    @Bean
    SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        return http
            .csrf(CsrfConfigurer::disable) // stateless bearer-token API
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .authorizeHttpRequests(a -> a.anyRequest().authenticated())
            .oauth2ResourceServer(o -> o.jwt(Customizer.withDefaults()))
            .build();
    }

    @Bean
    static MethodSecurityExpressionHandler expressionHandler(ZanzibarPermissionEvaluator evaluator) {
        var handler = new DefaultMethodSecurityExpressionHandler();
        handler.setPermissionEvaluator(evaluator);
        return handler;
    }
}
```

(`static` is the recommended form for method-security infrastructure beans, so they can be created early without initialising the whole configuration class.)

Note the layering. The filter chain only enforces *"you must be logged in"*. Everything finer-grained happens at method level, where we know which record is being touched.

## Step 5: Annotate the controllers

This is the payoff. Here is the book controller, REST and GraphQL side by side. The same annotations work on both, because method security does not care how the method was invoked:

```java
@RestController
@RequestMapping("books")
@RequiredArgsConstructor
class BookController {

    // REST: id from the URL
    @GetMapping("{bookId}")
    @PreAuthorize("hasPermission(#bookId, 'book', 'view')")
    public Book getBook(@PathVariable("bookId") long bookId) { ... }

    // GraphQL: id nested in an input object
    @MutationMapping
    @PreAuthorize("hasPermission(#updateBookRequest.id(), 'book', 'update')")
    public Book updateBook(@Argument UpdateBookRequest updateBookRequest) { ... }

    @MutationMapping
    @PreAuthorize("hasPermission(#bookId, 'book', 'delete')")
    public void deleteBook(@Argument Long bookId) { ... }
}
```

Read `hasPermission(#bookId, 'book', 'view')` as: *"does the current user have `view` on `book:<bookId>`?"* The `#bookId` refers to the method parameter, so it needs `-parameters` (Spring Boot's Gradle/Maven plugins set this for you) and works on nested values such as `#updateBookRequest.id()`.

What this gives you:

* The business method contains **no** authorization code.
* A reviewer sees the rule in the diff, right above the signature.
* Moving a book to another library, adding an admin to a parent library, or revoking a member requires **zero application changes**. It is a relationship write.

You can combine instance checks with coarse role checks using ordinary SpEL, for example let global admins through without a round-trip:

```java
@PreAuthorize("hasAuthority('admin') or hasPermission(#libraryId, 'library', 'manage')")
public void deleteLibrary(@Argument Long libraryId) { ... }
```

(Here `hasAuthority` is fed by the Keycloak realm roles, mapped through a `JwtAuthenticationConverter`.)

## Step 6: Keep SpiceDB in sync with your database

SpiceDB can only answer from the relationships it knows. Every time your application creates a record, it must also write the corresponding relations. In the demo, entities register a domain event and a listener writes the tuples after the transaction commits:

```java
@PrePersist
void onBookCreated() {
    registerEvent(new BookCreatedEvent(this));   // Spring Data AbstractAggregateRoot
}

@Component
@RequiredArgsConstructor
class BookEventListener {
    private final ZanzibarClient zanzibarClient;

    @Async
    @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
    public void onBookCreated(BookCreatedEvent e) {
        zanzibarClient.addRelation("book", e.getBookId(), "author",  "author",  e.getAuthorId());
        zanzibarClient.addRelation("book", e.getBookId(), "library", "library", e.getLibraryId());
    }
}
```

Two honest caveats:

1. **Two systems, no distributed transaction.** `AFTER_COMMIT` plus `@Async` means that if the process dies between commit and write, the record exists without relations: safely invisible (fail closed), but invisible. For production, use a transactional outbox (the demo's classpath includes Spring Modulith's event publication registry and Kafka externalisation for exactly this) so the relation write is retried until it succeeds.
2. **Consistency.** Using `minimizeLatency` is fast but may briefly read a slightly stale view. A user who just created a book can race their own read. SpiceDB returns a `ZedToken` on each write; pass it back with `at_least_as_fresh` on the next check when read-your-writes matters.

## Step 7: Lists need a different approach

`@PreAuthorize` checks one id. For "list all my books" you cannot call `hasPermission` per row; you would make N network calls. Ask SpiceDB the reverse question with `LookupResources`, and feed the ids into your query:

```java
@QueryMapping
@PreAuthorize("hasAuthority('author')")
public Window<Book> authorbooks(ScrollSubrange subrange) {
    var allowedIds = zanzibarClient.getAllowedResources("book", "view")
                                   .stream().map(Long::parseLong).toList();
    return bookRepository.findAllByIdIn(allowedIds, scrollPosition(subrange), limit(subrange), TITLE_SORT)
                         .map(bookMapper::toResponse);
}
```

The database still does the sorting and pagination, SpiceDB only decides *which ids are eligible*. For users who can see millions of records, look at SpiceDB's `LookupResources` streaming limits and consider denormalising, but for most business apps this pattern is plenty.

## Gotchas worth knowing

* **Every endpoint needs a rule.** Annotations are opt-in; a forgotten one is an open endpoint. Keep `anyRequest().authenticated()` as the floor and add an architecture test (ArchUnit) that fails when a controller method has no security annotation.
* **Don't forget nested access.** In the demo, GraphQL `@BatchMapping` resolvers load related objects (a book's author). Authorization on the parent does not automatically cover the child, so check there too, or design the schema so it cannot leak.
* **Fail closed.** A SpiceDB outage should deny, not allow. Think about timeouts on the gRPC stub, and let exceptions propagate to a `403`/`503` handler rather than swallowing them.
* **Test the model, not just the code.** SpiceDB schemas support assertions and validation files; run them in CI. Your Java tests then only need to prove the annotations are wired, not re-prove the graph.
* **Latency.** A check is one gRPC call, typically milliseconds. Put SpiceDB next to your app and reuse the channel (the client above does).

## Why this approach scales

Authorization becomes **data plus a schema**, not code:

| | Hand-rolled checks | ReBAC with SpiceDB |
|---|---|---|
| Where are the rules? | Spread over services and queries | One schema, version-controlled |
| New rule (e.g. parent-library inheritance) | Code change in every endpoint | One line in the schema |
| "Who can see this book?" | Read the code | `LookupSubjects` query |
| Revoke access | Update application state | Delete a relationship |
| Audit | Grep | Ask the service |

## Try it yourself

The demo is a Spring Boot 3 / Java 21 project with Keycloak for login, SpiceDB (backed by MySQL) for permissions and Kafka for event externalisation, all started with `docker compose up -d` and `./gradlew bootRun`. Import the sample schema and relationships with `zed import`, request a token for `john`, `mary` or a member, and compare which books each of them can fetch.

If you only want to experiment with the model first, paste the schema from Step 1 into the [AuthZed playground](https://play.authzed.com) and add some relationships.

*Next up: caveats (context-dependent permissions such as IP ranges), and encrypting sensitive columns in the same application.*
