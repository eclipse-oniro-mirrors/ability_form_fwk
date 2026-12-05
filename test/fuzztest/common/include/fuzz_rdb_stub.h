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

#ifndef FORM_FWK_FUZZ_RDB_STUB_H
#define FORM_FWK_FUZZ_RDB_STUB_H

#include "rdb_helper.h"

// Avoid opening a real rdb store: its background thread races static teardown at exit (UAF).
// Include this header only in fuzzers that would otherwise trigger RdbHelper::GetRdbStore.
namespace OHOS {
namespace NativeRdb {
inline std::shared_ptr<RdbStore> RdbHelper::GetRdbStore(
    const RdbStoreConfig &config, int version, RdbOpenCallback &openCallback, int &errCode)
{
    errCode = E_ERROR;
    return nullptr;
}
} // namespace NativeRdb
} // namespace OHOS

#endif // FORM_FWK_FUZZ_RDB_STUB_H
