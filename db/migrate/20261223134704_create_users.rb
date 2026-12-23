class CreateUsers < ActiveRecord::Migration[8.1]
  def change
    create_table :users do |t|
      t.string :iss, null: false
      t.string :sub, null: false
      t.string :name
      t.string :groups, array: true, null: false, default: []
      t.boolean :admin, null: false, default: false

      t.timestamps
    end
    add_index :users, %i[iss sub], unique: true
  end
end
