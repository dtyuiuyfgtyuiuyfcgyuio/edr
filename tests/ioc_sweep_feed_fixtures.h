/* Inline IOC feed fixtures for the sweep tests. Same JSON shape as the
 * ThreatIntelDetector feed (see user/threat_intel_detector.cpp). */
#ifndef EDR_IOC_SWEEP_FEED_FIXTURES_H
#define EDR_IOC_SWEEP_FEED_FIXTURES_H

namespace ioc_sweep_fixtures {

/* SHA-256(""):  e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
 * SHA-256("abc"): ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad */

inline const char* kValidFeed =
    "{\n"
    "  \"feed\": \"unit-test\",\n"
    "  \"indicators\": [\n"
    "    { \"id\": \"TI-9001\", \"type\": \"sha256\", \"value\": "
    "\"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855\", "
    "\"confidence\": \"high\", \"source\": \"vendor-x\" },\n"
    "    { \"id\": \"TI-9002\", \"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"low\", \"source\": \"vendor-x\", "
    "\"threat\": \"TestFamily\" },\n"
    "    { \"id\": \"TI-9003\", \"type\": \"domain\", \"value\": "
    "\"evil.example.com\", \"confidence\": \"medium\", \"source\": \"vendor-x\" },\n"
    "    { \"id\": \"TI-9004\", \"type\": \"ipv4\", \"value\": \"10.0.0.1\", "
    "\"confidence\": \"medium\", \"source\": \"vendor-x\" }\n"
    "  ]\n"
    "}\n";

inline const char* kTopLevelArrayFeed =
    "[\n"
    "  { \"id\": \"TI-8001\", \"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"high\", \"source\": \"vendor-y\" }\n"
    "]\n";

inline const char* kDuplicateFeed =
    "{\n"
    "  \"indicators\": [\n"
    "    { \"id\": \"A\", \"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"high\", \"source\": \"s\" },\n"
    "    { \"id\": \"A\", \"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"high\", \"source\": \"s\" },\n"
    "    { \"id\": \"B\", \"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"high\", \"source\": \"s\" },\n"
    "    { \"id\": \"C\", \"type\": \"sha256\", \"value\": "
    "\"E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855\", "
    "\"confidence\": \"high\", \"source\": \"s\" }\n"
    "  ]\n"
    "}\n";

inline const char* kNoSha256Feed =
    "{\n"
    "  \"indicators\": [\n"
    "    { \"id\": \"TI-7001\", \"type\": \"domain\", \"value\": "
    "\"evil.example.com\", \"confidence\": \"high\", \"source\": \"s\" },\n"
    "    { \"id\": \"TI-7002\", \"type\": \"ipv4\", \"value\": \"10.0.0.1\", "
    "\"confidence\": \"high\", \"source\": \"s\" }\n"
    "  ]\n"
    "}\n";

inline const char* kNotHexValueFeed =
    "{ \"indicators\": [ { \"id\": \"TI-6001\", \"type\": \"sha256\", "
    "\"value\": \"nothex\", \"confidence\": \"high\", \"source\": \"s\" } ] }\n";

inline const char* kShortHexValueFeed =
    "{ \"indicators\": [ { \"id\": \"TI-6002\", \"type\": \"sha256\", "
    "\"value\": \"ba7816bf\", \"confidence\": \"high\", \"source\": \"s\" } ] }\n";

inline const char* kMissingIdFeed =
    "{ \"indicators\": [ { \"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"high\", \"source\": \"s\" } ] }\n";

inline const char* kEmptyIdFeed =
    "{ \"indicators\": [ { \"id\": \"   \", \"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"high\", \"source\": \"s\" } ] }\n";

inline const char* kEntryNotObjectFeed =
    "{ \"indicators\": [ \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\" ] }\n";

inline const char* kRootScalarFeed = "42\n";

inline const char* kNoIndicatorsKeyFeed =
    "{ \"feed\": \"no-indicators-here\" }\n";

inline const char* kEmptyIndicatorsFeed = "{ \"indicators\": [] }\n";

inline const char* kBrokenJsonFeed = "{ \"indicators\": [ { \"id\": \n";

inline const char* kOversizedValueFeed =
    "{ \"indicators\": [ { \"id\": \"TI-5001\", \"type\": \"sha256\", "
    "\"value\": \"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", "
    "\"confidence\": \"high\", \"source\": \"s\" } ] }\n";

inline const char* kOversizedIdFeed =
    "{ \"indicators\": [ { \"id\": \"XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
    "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
    "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
    "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"
    "XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX\", "
    "\"type\": \"sha256\", \"value\": "
    "\"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\", "
    "\"confidence\": \"high\", \"source\": \"s\" } ] }\n";

} /* namespace ioc_sweep_fixtures */

#endif /* EDR_IOC_SWEEP_FEED_FIXTURES_H */
