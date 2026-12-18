function independentByteJhashArithmetic() {
  const modulus = 4294967296n;
  const norm = value => ((value % modulus) + modulus) % modulus;
  const rotate = (value, amount) => {
    if (!Number.isInteger(amount) || amount < 1 || amount > 31) throw Error("rotation domain");
    const v = norm(value), scale = 2n ** BigInt(amount);
    return (v * scale) % modulus + v / (modulus / scale);
  };
  const mixRows = [[0,2,1,4],[1,0,2,6],[2,1,0,8],[0,2,1,16],[1,0,2,19],[2,1,0,4]];
  const finalRows = [[2,1,14],[0,2,11],[1,0,25],[2,1,16],[0,2,4],[1,0,14],[2,1,24]];
  const mix = values => {
    const lane = values.map(norm);
    for (const [target, subtrahend, other, amount] of mixRows) {
      lane[target] = norm(lane[target] - lane[subtrahend]) ^ rotate(lane[subtrahend], amount);
      lane[subtrahend] = norm(lane[subtrahend] + lane[other]);
    }
    return lane;
  };
  const final = values => {
    const lane = values.map(norm);
    for (const [target, operand, amount] of finalRows)
      lane[target] = norm((lane[target] ^ lane[operand]) - rotate(lane[operand], amount));
    return lane[2];
  };
  const hashBytes = (bytes, seed) => {
    if (!(bytes instanceof Uint8Array) || bytes.length > 4294967295) throw Error("byte array domain");
    if (typeof seed !== "bigint" || seed < 0n || seed >= modulus) throw Error("seed domain");
    const length = bytes.length, initial = norm(3735928559n + BigInt(length) + seed);
    let lane = [initial, initial, initial];
    if (length === 0) return lane[2];
    const fullGroups = Math.floor((length - 1) / 12);
    for (let group = 0; group <= fullGroups; group++) {
      const start = group * 12, blockLength = Math.min(12, length - start);
      const additions = [0n,0n,0n];
      for (let i = 0; i < blockLength; i++)
        additions[Math.floor(i / 4)] += BigInt(bytes[start + i]) * 256n ** BigInt(i % 4);
      lane = lane.map((value, i) => norm(value + additions[i]));
      if (group < fullGroups) lane = mix(lane);
    }
    return final(lane);
  };
  return {hashBytes, mix, final, rotate, norm};
}
