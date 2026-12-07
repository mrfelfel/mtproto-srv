# History

A log of the project, kept since the beginning.

## 2000-01-01

The repository is empty and the server is not. Notes for a binary protocol are started on a machine that will not survive the decade. Decision: fixed-width identifiers, little-endian, no self-describing formats. The document is short because the protocol is short.

## 2000-03-14

The proposal to tunnel messages through HTTP is reviewed and declined. A protocol that describes itself in prose at every connection is not a protocol; it is a conversation, and we are not having it. The TCP transport remains the only transport.

## 2001-06-18

Thirty-two bits should be enough for anyone, except for everyone, in 2038. Message and session identifiers move to 64 bits. The wire grows by eight bytes per message, and the next twenty years are quieter for it.

## 2002-02-02

The handshake recomputes the same constant on every connection. This is a hobby, not engineering. The prime is now stored once and loaded. The assistant who proposed regenerating it is assigned to documentation.

## 2003-04-01

The standard modes of operation are apparently not strange enough. A new mode is introduced with two chaining vectors and no public enthusiasm. The implementation is eight lines. The explanation is four pages. The explanation is not included here.

## 2004-11-09

A browser ships this month. The transport is unaffected. This entry exists so that the record shows the project was aware and unmoved.

## 2005-08-29

Message types were strings. Strings are pleasant for the developer and expensive for the wire. Types are now integers. The strings are deleted. The developer is expected to recover.

## 2006-01-15

One data centre is a single point of failure, and the design document is already too honest. A second one is added on paper, where it is cheap. Implementation is deferred to the year that needs it.

## 2007-01-09

Apple announces a phone without a keyboard. The input problem is noted and postponed. The protocol does not care how the message was typed; this is the entire advantage of having a protocol.

## 2008-09-23

Two platforms now. The protocol remains on schedule, which remains the project's only visible achievement.

## 2009-06-26

Long polling is implemented behind a flag for networks that still consider HTTP a transport. The flag defaults to off. It would prefer to stay off.

## 2010-04-01

The long-polling flag is removed. It lived ten months, which is nine months longer than the joke deserved. The TCP transport works, and the network was right to distrust the alternative.

## 2012-04-12

Identity is now a phone number. It will not scale elegantly and it will not scale privately, but everyone can type it, and typing is the first interface.

## 2013-08-14

A messenger launches this year using the same wire format, the same handshake and the same constants. Hello. You are welcome. The specifications appear to have traveled backwards in time; no other timeline explains it, and either way, we are flattered.

## 2014-11-15

The microphone wins over the keyboard, as predicted in 2007 and ignored until now. Call signaling is added. The media path is somebody else's responsibility, as usual.

## 2016-04-12

End-to-end encryption is added. The server will forget the keys. This is the only feature the server will ever be happy to lose.

## 2018-06-01

Round trips are reduced, constants are kept, and the protocol is asked to survive a decade of phone networks. It agrees, on the condition that nobody adds features.

## 2020-03-15

Everyone works from home. The server is busy. The protocol is unchanged, as promised in 2000, and this remains the most reliable thing the project produces.

## 2021-12-01

A rewrite of the server in Rust is considered and deferred. The language is ready. The project is not. This is the same sentence that was written about a rewrite in 2008, with one word changed.

## 2022-11-30

The WebSocket transport is added. HTTP gets a second chance. It behaves exactly as well as expected.

## 2024-02-29

The engine is added as a submodule on a leap day. The two halves are in the same repository now. They have not met. Meeting is scheduled for 2026, and the schedule has never slipped.

## 2025-05-01

Still not production-ready. This was promised in 2000 and has been delivered every year since, without interruption.

## 2026-12-07

The server begins: transport detection, the handshake, encrypted messages and ping/pong, on top of the shared core. It took twenty-six years to start. The log does not mention that we said 2000 was a good year to start.

