/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <gtest/gtest.h>

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include "form_async_callback.h"

using namespace testing::ext;
using namespace OHOS::AppExecFwk;

namespace {

// Shared state so all adapter copies (and the test fixture) see the same data.
struct MockAdapterState {
    std::vector<std::string> calls;
    std::vector<std::function<void()>> postedTasks;
    int postedCallCount = 0;
    int scopeDepth = 0;
};

// Mock EnvAdapter: defers PostToMain, records the call sequence.
class MockEnvAdapter {
public:
    using EnvType = void;

    explicit MockEnvAdapter(EnvType *env = reinterpret_cast<EnvType *>(0x1))
        : env_(env), state_(std::make_shared<MockAdapterState>()) {}

    EnvType *GetEnv() const { return env_; }

    bool PostToMain(std::function<void()> fn)
    {
        state_->postedCallCount++;
        if (!postToMainResult_) {
            return false;
        }
        state_->postedTasks.emplace_back(std::move(fn));
        return true;
    }

    bool EnterScope()
    {
        state_->calls.emplace_back("EnterScope");
        state_->scopeDepth++;
        return enterScopeResult_;
    }

    void ExitScope()
    {
        state_->calls.emplace_back("ExitScope");
        state_->scopeDepth--;
    }

    std::shared_ptr<MockAdapterState> GetState() const { return state_; }

    // Lets a case force the scope-open failure path.
    void SetEnterScopeResult(bool result) { enterScopeResult_ = result; }
    void SetPostToMainResult(bool result) { postToMainResult_ = result; }

private:
    EnvType *env_;
    std::shared_ptr<MockAdapterState> state_;
    bool enterScopeResult_ = true;
    bool postToMainResult_ = true;
};

class TestCallbackClient : public FormCallbackClient<MockEnvAdapter> {
public:
    explicit TestCallbackClient(MockEnvAdapter adapter)
        : FormCallbackClient<MockEnvAdapter>(std::move(adapter)) {}

    int invokeCount = 0;
    using FormCallbackClient<MockEnvAdapter>::PostTask;

protected:
    void InvokeCallback() override
    {
        invokeCount++;
    }
};

class FmsFormAsyncCallbackTest : public testing::Test {
public:
    static void SetUpTestCase();
    static void TearDownTestCase();
    void SetUp();
    void TearDown();
};

void FmsFormAsyncCallbackTest::SetUpTestCase() {}
void FmsFormAsyncCallbackTest::TearDownTestCase() {}
void FmsFormAsyncCallbackTest::SetUp() {}
void FmsFormAsyncCallbackTest::TearDown() {}

/**
 * @tc.name: PostTask_FullChain_001
 * @tc.desc: PostTask dispatches full chain: PostToMain -> EnterScope -> InvokeCallback -> ExitScope.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormAsyncCallbackTest, PostTask_FullChain_001, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PostTask_FullChain_001 start";

    MockEnvAdapter adapter;
    auto state = adapter.GetState();
    auto client = std::make_shared<TestCallbackClient>(adapter);

    EXPECT_EQ(state->calls.size(), 0u);
    EXPECT_EQ(state->postedCallCount, 0);

    client->PostTask();

    // Posted but not yet executed.
    EXPECT_EQ(state->postedCallCount, 1);
    EXPECT_EQ(state->calls.size(), 0u);
    EXPECT_EQ(client->invokeCount, 0);
    ASSERT_EQ(state->postedTasks.size(), 1u);

    auto fn = std::move(state->postedTasks[0]);
    state->postedTasks.clear();
    fn();

    EXPECT_EQ(client->invokeCount, 1);
    ASSERT_EQ(state->calls.size(), 2u);
    EXPECT_EQ(state->calls[0], "EnterScope");
    EXPECT_EQ(state->calls[1], "ExitScope");
    EXPECT_EQ(state->scopeDepth, 0);

    GTEST_LOG_(INFO) << "PostTask_FullChain_001 end";
}

/**
 * @tc.name: PostTask_WeakExpired_002
 * @tc.desc: If shared_ptr expires before posted task runs, InvokeCallback is skipped.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormAsyncCallbackTest, PostTask_WeakExpired_002, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PostTask_WeakExpired_002 start";

    MockEnvAdapter adapter;
    auto state = adapter.GetState();
    int invokeCount = 0;

    // Create client in inner scope; posted fn survives via shared state.
    {
        struct CountClient : public FormCallbackClient<MockEnvAdapter> {
            int &ref;
            CountClient(MockEnvAdapter a, int &r)
                : FormCallbackClient<MockEnvAdapter>(std::move(a)), ref(r) {}
        protected:
            void InvokeCallback() override { ref++; }
        };

        auto client = std::make_shared<CountClient>(adapter, invokeCount);
        client->PostTask();
        EXPECT_EQ(state->postedCallCount, 1);
        ASSERT_EQ(state->postedTasks.size(), 1u);
        // Client destroyed here.
    }

    // Execute the posted task — weak_from_this expired, no InvokeCallback.
    auto fn = std::move(state->postedTasks[0]);
    state->postedTasks.clear();
    fn();

    EXPECT_EQ(invokeCount, 0);
    // No scope operations either (early return before scope).
    EXPECT_EQ(state->calls.size(), 0u);

    GTEST_LOG_(INFO) << "PostTask_WeakExpired_002 end";
}

/**
 * @tc.name: PostTask_EnvNull_003
 * @tc.desc: PostTask always posts; the env null-check now runs on the main thread
 *           inside the task, so a bare binder-thread call still delivers.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormAsyncCallbackTest, PostTask_EnvNull_003, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PostTask_EnvNull_003 start";

    MockEnvAdapter adapter(nullptr);
    auto state = adapter.GetState();
    auto client = std::make_shared<TestCallbackClient>(adapter);

    client->PostTask();

    // The task is always posted now; nothing runs until the main thread picks it up.
    EXPECT_EQ(state->postedCallCount, 1);
    ASSERT_EQ(state->postedTasks.size(), 1u);
    EXPECT_EQ(state->calls.size(), 0u);
    EXPECT_EQ(client->invokeCount, 0);

    // Running the task on the main thread hits the env null-check: no scope, no callback.
    auto fn = std::move(state->postedTasks[0]);
    state->postedTasks.clear();
    fn();

    EXPECT_EQ(state->calls.size(), 0u);
    EXPECT_EQ(client->invokeCount, 0);

    GTEST_LOG_(INFO) << "PostTask_EnvNull_003 end";
}

/**
 * @tc.name: PostTask_MultiIndependent_004
 * @tc.desc: Multiple PostTask calls on separate clients are fully independent.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormAsyncCallbackTest, PostTask_MultiIndependent_004, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PostTask_MultiIndependent_004 start";

    MockEnvAdapter adapterA;
    auto stateA = adapterA.GetState();
    auto clientA = std::make_shared<TestCallbackClient>(adapterA);

    MockEnvAdapter adapterB;
    auto stateB = adapterB.GetState();
    auto clientB = std::make_shared<TestCallbackClient>(adapterB);

    clientA->PostTask();
    clientB->PostTask();
    clientA->PostTask();

    EXPECT_EQ(stateA->postedCallCount, 2);
    EXPECT_EQ(stateB->postedCallCount, 1);
    ASSERT_EQ(stateA->postedTasks.size(), 2u);
    ASSERT_EQ(stateB->postedTasks.size(), 1u);

    for (auto &fn : stateA->postedTasks) {
        fn();
    }
    stateA->postedTasks.clear();

    EXPECT_EQ(clientA->invokeCount, 2);
    EXPECT_EQ(stateA->scopeDepth, 0);
    // B unaffected.
    EXPECT_EQ(clientB->invokeCount, 0);
    EXPECT_EQ(stateB->scopeDepth, 0);

    for (auto &fn : stateB->postedTasks) {
        fn();
    }
    stateB->postedTasks.clear();

    EXPECT_EQ(clientB->invokeCount, 1);
    EXPECT_EQ(stateB->scopeDepth, 0);

    GTEST_LOG_(INFO) << "PostTask_MultiIndependent_004 end";
}

/**
 * @tc.name: PostTask_ScopeOpenFailed_005
 * @tc.desc: When EnterScope() returns false, the skeleton drops the callback and never calls ExitScope().
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormAsyncCallbackTest, PostTask_ScopeOpenFailed_005, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PostTask_ScopeOpenFailed_005 start";

    MockEnvAdapter adapter;
    adapter.SetEnterScopeResult(false);
    auto state = adapter.GetState();
    auto client = std::make_shared<TestCallbackClient>(adapter);

    client->PostTask();
    ASSERT_EQ(state->postedTasks.size(), 1u);

    auto fn = std::move(state->postedTasks[0]);
    state->postedTasks.clear();
    fn();

    // EnterScope was attempted, but no callback ran and ExitScope was not called.
    ASSERT_EQ(state->calls.size(), 1u);
    EXPECT_EQ(state->calls[0], "EnterScope");
    EXPECT_EQ(client->invokeCount, 0);

    GTEST_LOG_(INFO) << "PostTask_ScopeOpenFailed_005 end";
}

/**
 * @tc.name: PostTask_PostToMainFailed_006
 * @tc.desc: When PostToMain() returns false, PostTask returns false and does not run callback.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormAsyncCallbackTest, PostTask_PostToMainFailed_006, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PostTask_PostToMainFailed_006 start";

    MockEnvAdapter adapter;
    adapter.SetPostToMainResult(false);
    auto state = adapter.GetState();
    auto client = std::make_shared<TestCallbackClient>(adapter);

    EXPECT_FALSE(client->PostTask());
    EXPECT_EQ(state->postedCallCount, 1);
    EXPECT_EQ(state->postedTasks.size(), 0u);
    EXPECT_EQ(state->calls.size(), 0u);
    EXPECT_EQ(client->invokeCount, 0);

    GTEST_LOG_(INFO) << "PostTask_PostToMainFailed_006 end";
}

/**
 * @tc.name: PostTask_TemplatePostToMainFailed_007
 * @tc.desc: Template PostTask(Task&&) returns false and does not run task when PostToMain fails.
 * @tc.type: FUNC
 */
HWTEST_F(FmsFormAsyncCallbackTest, PostTask_TemplatePostToMainFailed_007, TestSize.Level0)
{
    GTEST_LOG_(INFO) << "PostTask_TemplatePostToMainFailed_007 start";

    MockEnvAdapter adapter;
    adapter.SetPostToMainResult(false);
    auto state = adapter.GetState();
    auto client = std::make_shared<TestCallbackClient>(adapter);
    int taskRuns = 0;

    EXPECT_FALSE(client->PostTask([&taskRuns]() { taskRuns++; }));
    EXPECT_EQ(taskRuns, 0);
    EXPECT_EQ(state->postedCallCount, 1);
    EXPECT_EQ(state->postedTasks.size(), 0u);
    EXPECT_EQ(state->calls.size(), 0u);

    GTEST_LOG_(INFO) << "PostTask_TemplatePostToMainFailed_007 end";
}

} // namespace
