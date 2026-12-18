package app.byteland.ghidra.api;

import static app.byteland.ghidra.api.ApiRegistry.selector;
import static app.byteland.ghidra.api.ApiRegistry.text;

import app.byteland.ghidra.api.ApiMethod.MethodEffects;
import java.util.Map;

final class TransactionMethods implements ApiMethodProvider {
  private final ApiRegistry registry;

  TransactionMethods(ApiRegistry registry) {
    this.registry = registry;
  }

  @Override
  public void register() {
    Map<String, Object> changeSchema =
        WireSchema.object(
            ApiSchemaCatalog.props(
                "id", WireSchema.nonBlankString(),
                "method", WireSchema.nonBlankString(),
                "description", WireSchema.string()),
            "id",
            "method");
    Map<String, Object> output =
        WireSchema.object(
            ApiSchemaCatalog.props(
                "id", WireSchema.nonBlankString(),
                "state", WireSchema.stringEnum("active", "committed", "aborted"),
                "changes", WireSchema.array(changeSchema, 0, Integer.MAX_VALUE),
                "rolled_back", WireSchema.bool()),
            "id",
            "state",
            "changes",
            "rolled_back");
    Map<String, Object> selectorSchema = ApiRegistry.selectorSchema(ApiVocabulary.ID);
    registry.writeResult(
        "transaction.begin",
        MethodEffects.mutationWithoutTransaction(false, false),
        "Begin an explicit transaction that spans bridge requests. Mutating methods nest inside it until commit or abort.",
        ApiSchemaCatalog.input(Map.of()),
        output,
        request -> registry.beginExplicitTransaction());
    registry.writeResult(
        "transaction.commit",
        MethodEffects.mutationWithoutTransaction(false, false),
        "Commit the active explicit transaction and return the change ids it made.",
        ApiSchemaCatalog.selectorOnlyInput(selectorSchema),
        output,
        request -> registry.commitExplicitTransaction(text(selector(request), ApiVocabulary.ID)));
    registry.writeResult(
        "transaction.abort",
        MethodEffects.mutationWithoutTransaction(true, false),
        "Abort the active explicit transaction, rolling back its changes and returning their change ids.",
        ApiSchemaCatalog.selectorOnlyInput(selectorSchema),
        output,
        request -> registry.abortExplicitTransaction(text(selector(request), ApiVocabulary.ID)));
  }
}
