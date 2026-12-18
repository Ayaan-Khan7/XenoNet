// Shared test helper: give each test file a clean database, deterministically.
//
// On connect, Mongoose creates collections and indexes in the background. If we
// dropped the database while that was still running, we'd get a half-created
// time-series collection or missing unique indexes (flaky tests). So: wait for
// the background work, drop, then recreate every collection and index ourselves.
import mongoose from 'mongoose';

export async function resetDatabase() {
  const models = mongoose.modelNames().map((n) => mongoose.model(n));
  await Promise.all(models.map((m) => m.init().catch(() => {})));
  await mongoose.connection.dropDatabase();
  for (const m of models) {
    await m.createCollection();
    await m.syncIndexes();
  }
}
