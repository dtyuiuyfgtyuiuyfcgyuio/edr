/*
 * Executable tests for the exact pure decision helpers used by the WFP
 * classify callbacks. BFE arbitration remains a VM-only verification item.
 */
#include "../driver/wfp_classify_policy.h"

#include <cstdio>
#include <cstdlib>

namespace {

enum {
    ACTION_BLOCK = 1,
    ACTION_PERMIT = 2,
    ACTION_CONTINUE = 3,
    ACTION_WRITE = 0x10,
    OTHER_RIGHT = 0x20
};

struct V4Case {
    const char* name;
    unsigned int action;
    unsigned int rights;
    int blockEnabled;
    int ruleMatched;
    unsigned int expectedAction;
    unsigned int expectedRights;
    int expectedActionChanged;
    int expectedRightsChanged;
    int expectedBlocked;
};

void Expect(bool condition, const char* test, const char* detail)
{
    if (!condition) {
        std::fprintf(stderr, "FAIL %s: %s\n", test, detail);
        std::exit(1);
    }
}

void TestV4EnforcementMatrix()
{
    const V4Case cases[] = {
        {"prior block preserved", ACTION_BLOCK, ACTION_WRITE, 1, 1,
         ACTION_BLOCK, ACTION_WRITE, 0, 0, 0},
        {"permit without write right preserved", ACTION_PERMIT, 0, 1, 1,
         ACTION_PERMIT, 0, 0, 0, 0},
        {"continue without write right preserved", ACTION_CONTINUE, 0, 1, 1,
         ACTION_CONTINUE, 0, 0, 0, 0},
        {"disabled block policy preserves permit", ACTION_PERMIT,
         ACTION_WRITE, 0, 1, ACTION_PERMIT, ACTION_WRITE, 0, 0, 0},
        {"unmatched flow preserves continue", ACTION_CONTINUE,
         ACTION_WRITE, 1, 0, ACTION_CONTINUE, ACTION_WRITE, 0, 0, 0},
        {"queue-null startup preserves continue", ACTION_CONTINUE,
         ACTION_WRITE, 0, 0, ACTION_CONTINUE, ACTION_WRITE, 0, 0, 0},
        {"matching flow without write right stays unchanged", ACTION_PERMIT,
         OTHER_RIGHT, 1, 1, ACTION_PERMIT, OTHER_RIGHT, 0, 0, 0},
        {"matching flow blocks only with write right", ACTION_CONTINUE,
         ACTION_WRITE, 1, 1, ACTION_BLOCK, 0, 1, 1, 1},
        {"block clears only action-write right", ACTION_PERMIT,
         ACTION_WRITE | OTHER_RIGHT, 1, 1, ACTION_BLOCK, OTHER_RIGHT,
         1, 1, 1},
    };

    for (const V4Case& test : cases) {
        const EDR_WFP_ACTION_RESULT got = EdrWfpApplyV4Enforcement(
            test.action, test.rights, ACTION_WRITE, ACTION_BLOCK,
            test.blockEnabled, test.ruleMatched);
        Expect(got.ActionType == test.expectedAction, test.name,
               "unexpected output action");
        Expect(got.Rights == test.expectedRights, test.name,
               "unexpected action rights");
        Expect(got.ActionChanged == test.expectedActionChanged, test.name,
               "action write was not gated correctly");
        Expect(got.RightsChanged == test.expectedRightsChanged, test.name,
               "rights write was not gated correctly");
        Expect(got.Blocked == test.expectedBlocked, test.name,
               "unexpected block audit decision");
    }
}

void TestV6InspectionRights()
{
    struct Case {
        const char* name;
        unsigned int action;
        unsigned int rights;
        unsigned int expectedAction;
        int expectedActionChanged;
    };
    const Case cases[] = {
        {"prior block preserved", ACTION_BLOCK, ACTION_WRITE, ACTION_BLOCK, 0},
        {"hard permit is not overwritten", ACTION_PERMIT, 0, ACTION_PERMIT, 0},
        {"writable permit continues arbitration", ACTION_PERMIT, ACTION_WRITE,
         ACTION_CONTINUE, 1},
        {"continue remains continue", ACTION_CONTINUE, 0, ACTION_CONTINUE, 0},
        {"writable continue remains continue", ACTION_CONTINUE, ACTION_WRITE,
         ACTION_CONTINUE, 0},
    };

    for (const Case& test : cases) {
        const EDR_WFP_ACTION_RESULT got = EdrWfpApplyV6Inspection(
            test.action, test.rights, ACTION_WRITE, ACTION_BLOCK,
            ACTION_CONTINUE);
        Expect(got.ActionType == test.expectedAction, test.name,
               "unexpected inspection action");
        Expect(got.Rights == test.rights, test.name,
               "inspection changed action rights");
        Expect(got.ActionChanged == test.expectedActionChanged, test.name,
               "inspection attempted an action write without the right");
        Expect(got.RightsChanged == 0, test.name,
               "inspection changed action rights");
        Expect(got.Blocked == 0, test.name,
               "inspection produced an enforcement decision");
    }
}

} // namespace

int main()
{
    TestV4EnforcementMatrix();
    TestV6InspectionRights();
    std::puts("WFP classify decision contract passed");
    return 0;
}
