import { refreshEntries } from "./entries.js";
import { initializeSession } from "./session.js";
import { setSyncRefresh } from "./sync.js";

setSyncRefresh(refreshEntries);
initializeSession();
